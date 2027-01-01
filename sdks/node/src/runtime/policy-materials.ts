/**
 * FS-03 policy material acceptance, SDK-local envelope, refresh and material source.
 *
 * Node mirror of sdks/python/src/foundation_sdk/runtime/policy_materials.py:
 * consumes the frozen Contract 1.0 object schemas through sdk-core, validates
 * complete snapshots against an injected PolicySnapshotSource, persists a
 * versioned SDK-local envelope in the existing FS-01 SnapshotStore
 * (snapshot_bytes) and exposes VerifiedPolicySnapshot for LocalPep.
 *
 * Per DEC-034 (D-FS03-05) the bootstrap response policy_attestation is checked
 * only for structure, signature, head and content binding and is never used as
 * a readiness basis; readiness comes from a fresh closed AttestationRequest
 * round trip validated by the frozen S06 validatePolicyAttestation. Real
 * Foundation online attestation and platform interoperability stay UNCOVERED.
 */

import { createHash, createPublicKey, randomBytes, verify as cryptoVerify } from "node:crypto";

import {
  ContractError,
  attestationRequestDigest,
  bootstrapRequestDigest,
  canonicalize,
  componentDigests,
  loadSnapshot,
  manifestDigest,
  parseSnapshotTime,
  snapshotContentDigest,
  snapshotDomains,
  validateBootstrapPin,
  validateEffectiveAction,
  validateLocalPepBundleBindings,
  validatePolicyAttestation,
  validateSnapshotHead,
  verifyRootRotation,
} from "@foundation/sdk-core";

import { contractError, errorCodeOf, isContractError, isRecord } from "./errors.js";
import { AnchoredClock, type ReceivedAnchor } from "./clock.js";
import { BootstrapRequest, VerifiedBootstrap, type BootstrapAuthority } from "./core.js";
import { Cancellation, Deadline, PortBinding, SnapshotWatermark, VerifiedMaterialBundle, type Clock, type SnapshotStore, type VerifiedMaterialBundleInit } from "../ports/contracts.js";

export const ENVELOPE_SCHEMA = "omni.foundation.sdk-policy-material-envelope.v1";
export const CHECKPOINT_SCHEMA = "omni.foundation.sdk-policy-recovery-checkpoint.v1";
export const CHECKPOINT_VERSION = 1;
export const SDK_VERSION = "0.1.0";
export const BOOTSTRAP_RESPONSE_TYP = "omni-bootstrap-response+jws";
const BOOTSTRAP_RESPONSE_DOMAIN = "omni.foundation.bootstrap-response.v1";
const POLICY_ATTESTATION_TYP = "omni-policy-attestation+jws";
const POLICY_ATTESTATION_DOMAIN = snapshotDomains.policyAttestation;
const BOOTSTRAP_REQUEST_TYP_DOMAIN = snapshotDomains.bootstrapRequest;

const SDK_SEMVER: readonly [number, number, number] = [0, 1, 0];
const FUTURE_SKEW_MS = 5_000;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const ID = /^[a-z][a-z0-9_-]{0,127}$/;
const SEMVER = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/;
const CURSOR = /^rev:(global|tenant:[a-z][a-z0-9-]{0,55}|caller:[a-z][a-z0-9-]{0,55}:[a-z][a-z0-9_-]{0,127}):([1-9][0-9]*)$/;
const MAX_REVISION = (1n << 64n) - 1n;
const BOOTSTRAP_RESPONSE_FIELDS = [
  "schema", "contract_version", "request_id", "request_digest", "nonce", "workload_id", "trust_bundle",
  "snapshot_head", "snapshot_content", "policy_attestation", "sdk_min_version", "issued_at", "valid_until",
  "response_digest", "signatures",
];
const BOOTSTRAP_RESPONSE_SIGNATURE_HEADER = ["alg", "kid", "typ", "contract_version", "response_digest"];
const ENVELOPE_FIELDS = ["schema", "sdk_version", "snapshot_head", "snapshot_content", "policy_recovery_checkpoint"];
const CHECKPOINT_FIELDS = [
  "schema", "version", "snapshot_id", "policy_revision", "policy_head_revision", "content_digest",
  "composition_digest", "rbac_compiler_owner", "rbac_compiler_version", "rbac_compiler_revision",
  "rbac_input_digest", "policy_dependencies", "identity_revision", "identity_epoch", "trust_revision",
  "trust_epoch", "registration_revision", "revocation_cursor", "revocation_digest", "snapshot_digest",
  "head_digest",
];

type RecordValue = Record<string, unknown>;

function invalid(message: string, code = "invalid_request"): ContractError {
  return contractError(code, message);
}

function exactKeys(value: RecordValue, expected: readonly string[]): boolean {
  const keys = Object.keys(value);
  return keys.length === expected.length && keys.every((key) => expected.includes(key));
}

function sha256DigestHex(bytes: Uint8Array): string {
  return `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
}

function revisionString(value: unknown, label: string): bigint {
  if (typeof value !== "string" || !/^(?:0|[1-9][0-9]{0,19})$/.test(value)) {
    throw invalid(`${label} is outside the canonical uint64 string grammar`);
  }
  const parsed = BigInt(value);
  if (parsed > MAX_REVISION) throw invalid(`${label} exceeds uint64`);
  return parsed;
}

function nonNegativeInteger(value: unknown, label: string): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 0) {
    throw invalid(`${label} must be a non-negative integer`);
  }
  return value;
}

function canonicalTime(value: Date): string {
  return value.toISOString();
}

function parseTime(value: unknown, label: string): Date {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)) {
    throw invalid(`${label} must use YYYY-MM-DDTHH:mm:ss.sssZ`);
  }
  const parsed = parseSnapshotTime(value, label);
  if (parsed.toISOString() !== value) throw invalid(`${label} is not a canonical UTC millisecond time`);
  return parsed;
}

function deltaMs(later: Date, earlier: Date): number {
  return later.getTime() - earlier.getTime();
}

function same(left: unknown, right: unknown): boolean {
  const a = Buffer.from(canonicalize(left));
  const b = Buffer.from(canonicalize(right));
  return a.equals(b);
}

function deepCopy<T>(value: T): T {
  return structuredClone(value);
}

function semver(value: unknown, label: string): readonly [number, number, number] {
  if (typeof value !== "string") throw invalid(`${label} must be a MAJOR.MINOR.PATCH semver`);
  const match = SEMVER.exec(value);
  if (match === null) throw invalid(`${label} must be a MAJOR.MINOR.PATCH semver`);
  return [Number(match[1]), Number(match[2]), Number(match[3])];
}

function checkSdkMinVersion(value: unknown): void {
  const minimum = semver(value, "sdk_min_version");
  if (
    minimum[0] !== SDK_SEMVER[0]
    || minimum[1] > SDK_SEMVER[1]
    || (minimum[1] === SDK_SEMVER[1] && minimum[2] > SDK_SEMVER[2])
  ) {
    throw contractError("forbidden", "BootstrapResponse sdk_min_version is not compatible with this official SDK version");
  }
}

function base64urlDecode(value: string, label: string): Buffer {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]*$/.test(value) || value.length % 4 === 1) {
    throw invalid(`${label} is not canonical unpadded base64url`);
  }
  const decoded = Buffer.from(value, "base64url");
  if (decoded.toString("base64url") !== value) throw invalid(`${label} is not canonical unpadded base64url`);
  return decoded;
}

function publicKeyFromJwk(jwk: RecordValue): ReturnType<typeof createPublicKey> {
  if (
    !isRecord(jwk)
    || Object.keys(jwk).length !== 3
    || jwk.kty !== "OKP"
    || jwk.crv !== "Ed25519"
    || typeof jwk.x !== "string"
  ) {
    throw invalid("trust key must be a closed three-member public OKP JWK");
  }
  return createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: jwk.x }, format: "jwk" });
}

function cursorParts(cursor: string): [string, bigint] {
  const match = CURSOR.exec(cursor);
  if (match === null) throw invalid("cursor is not a canonical revocation cursor");
  return [match[1] as string, BigInt(match[2] as string)];
}

// --------------------------------------------------------------------------- //
// Ports and configuration
// --------------------------------------------------------------------------- //
export interface PolicySnapshotSource {
  readonly productionBacked?: boolean;
  bootstrap(request: RecordValue, options: { deadline: Deadline; cancellation: Cancellation }): Promise<RecordValue>;
  head(scope: RecordValue, options: { deadline: Deadline; cancellation: Cancellation }): Promise<RecordValue>;
  snapshot(snapshotId: string, options: { deadline: Deadline; cancellation: Cancellation }): Promise<RecordValue>;
  attest(request: RecordValue, options: { deadline: Deadline; cancellation: Cancellation }): Promise<RecordValue>;
  revocations(cursor: string | null, limit: number, options: { deadline: Deadline; cancellation: Cancellation }): Promise<RecordValue>;
}

export class PolicyMaterialLimits {
  readonly maxEnvelopeBytes: number;
  readonly maxRevocationPageEntries: number;

  constructor(options: { maxEnvelopeBytes?: number; maxRevocationPageEntries?: number } = {}) {
    this.maxEnvelopeBytes = options.maxEnvelopeBytes ?? 48 * 1024 * 1024;
    this.maxRevocationPageEntries = options.maxRevocationPageEntries ?? 1000;
    if (!Number.isInteger(this.maxEnvelopeBytes) || this.maxEnvelopeBytes <= 0) {
      throw invalid("max_envelope_bytes must be a positive integer");
    }
    if (!Number.isInteger(this.maxRevocationPageEntries) || this.maxRevocationPageEntries <= 0 || this.maxRevocationPageEntries > 1000) {
      throw invalid("max_revocation_page_entries must be in 1..1000");
    }
    Object.freeze(this);
  }
}

export class PolicyMaterialConfig {
  readonly serviceId: string;
  readonly workloadId: string;
  readonly trustDomain: string;
  readonly snapshotScope: RecordValue;
  readonly source: PolicySnapshotSource;
  readonly snapshotStore: SnapshotStore;
  readonly clock: Clock;
  readonly limits: PolicyMaterialLimits;

  constructor(options: {
    serviceId: string; workloadId: string; trustDomain: string; snapshotScope: RecordValue;
    source: PolicySnapshotSource; snapshotStore: SnapshotStore; clock: Clock; limits?: PolicyMaterialLimits;
  }) {
    for (const [label, value] of [["service_id", options.serviceId], ["workload_id", options.workloadId], ["trust_domain", options.trustDomain]] as const) {
      if (typeof value !== "string" || !ID.test(value)) throw invalid(`${label} must be a canonical id`);
    }
    if (!isRecord(options.snapshotScope)) throw invalid("snapshot_scope must be a PolicyScope object");
    const scope = deepCopy(options.snapshotScope) as RecordValue;
    validateScopeShape(scope);
    for (const method of ["bootstrap", "head", "snapshot", "attest", "revocations"] as const) {
      if (typeof (options.source as unknown as RecordValue)[method] !== "function") {
        throw invalid(`PolicySnapshotSource is missing ${method}()`);
      }
    }
    const store = options.snapshotStore;
    if (store === null || typeof store !== "object" || typeof store.load !== "function" || typeof store.compareAndSave !== "function") {
      throw invalid("SnapshotStore is missing load()/compare_and_save()");
    }
    if (typeof options.clock?.wallTime !== "function" || typeof options.clock?.monotonic !== "function") {
      throw invalid("clock must provide wallTime() and monotonic()");
    }
    const limits = options.limits ?? new PolicyMaterialLimits();
    if (!(limits instanceof PolicyMaterialLimits)) throw invalid("limits must be PolicyMaterialLimits");
    this.serviceId = options.serviceId;
    this.workloadId = options.workloadId;
    this.trustDomain = options.trustDomain;
    this.snapshotScope = deepCopy(scope);
    this.source = options.source;
    this.snapshotStore = store;
    this.clock = options.clock;
    this.limits = limits;
    Object.freeze(this);
  }
}

function validateScopeShape(scope: RecordValue): void {
  const kind = scope.scope_type;
  const tenant = scope.tenant_id;
  const caller = scope.caller_id;
  if (kind === "GLOBAL") {
    if (tenant !== null || caller !== null || scope.scope_key !== "global") {
      throw invalid("PolicyScope fields and scope_key disagree");
    }
  } else if (kind === "TENANT") {
    if (typeof tenant !== "string" || caller !== null || scope.scope_key !== `tenant:${tenant}`) {
      throw invalid("PolicyScope fields and scope_key disagree");
    }
  } else if (kind === "CALLER") {
    if (typeof tenant !== "string" || typeof caller !== "string" || scope.scope_key !== `caller:${tenant}:${caller}`) {
      throw invalid("PolicyScope fields and scope_key disagree");
    }
  } else {
    throw invalid("PolicyScope type is not supported");
  }
}

// --------------------------------------------------------------------------- //
// Recovery checkpoint
// --------------------------------------------------------------------------- //
export interface PolicyRecoveryCheckpointInit {
  snapshotId: string;
  policyRevision: bigint;
  policyHeadRevision: bigint;
  contentDigest: string;
  compositionDigest: string;
  rbacCompilerOwner: string;
  rbacCompilerVersion: string;
  rbacCompilerRevision: bigint;
  rbacInputDigest: string;
  policyDependencies: readonly RecordValue[];
  identityRevision: bigint;
  identityEpoch: bigint;
  trustRevision: bigint;
  trustEpoch: bigint;
  registrationRevision: bigint;
  revocationCursor: string;
  revocationDigest: string | null;
  snapshotDigest: string;
  headDigest: string;
}

function checkRevisionBigInt(value: bigint, label: string): bigint {
  if (typeof value !== "bigint" || value < 0n || value > MAX_REVISION) {
    throw invalid(`${label} must be an unsigned 64-bit integer`);
  }
  return value;
}

export class PolicyRecoveryCheckpoint {
  readonly schema = CHECKPOINT_SCHEMA;
  readonly version = CHECKPOINT_VERSION;
  readonly snapshotId: string;
  readonly policyRevision: bigint;
  readonly policyHeadRevision: bigint;
  readonly contentDigest: string;
  readonly compositionDigest: string;
  readonly rbacCompilerOwner: string;
  readonly rbacCompilerVersion: string;
  readonly rbacCompilerRevision: bigint;
  readonly rbacInputDigest: string;
  readonly policyDependencies: readonly RecordValue[];
  readonly identityRevision: bigint;
  readonly identityEpoch: bigint;
  readonly trustRevision: bigint;
  readonly trustEpoch: bigint;
  readonly registrationRevision: bigint;
  readonly revocationCursor: string;
  readonly revocationDigest: string | null;
  readonly snapshotDigest: string;
  readonly headDigest: string;

  constructor(init: PolicyRecoveryCheckpointInit) {
    if (typeof init.snapshotId !== "string" || !ID.test(init.snapshotId)) throw invalid("checkpoint snapshot_id must be a canonical id");
    for (const label of ["policyRevision", "policyHeadRevision", "rbacCompilerRevision", "identityRevision", "identityEpoch", "trustRevision", "trustEpoch", "registrationRevision"] as const) {
      checkRevisionBigInt(init[label], label);
    }
    for (const label of ["contentDigest", "compositionDigest", "rbacInputDigest", "snapshotDigest", "headDigest"] as const) {
      if (typeof init[label] !== "string" || !DIGEST.test(init[label])) throw invalid(`checkpoint ${label} must be a sha256 digest`);
    }
    if (typeof init.rbacCompilerOwner !== "string" || !ID.test(init.rbacCompilerOwner)) throw invalid("checkpoint rbac_compiler_owner must be a canonical id");
    if (init.rbacCompilerVersion !== "rbac-to-policy.v1") throw invalid("checkpoint rbac_compiler_version must be rbac-to-policy.v1");
    cursorParts(init.revocationCursor);
    if (init.revocationDigest !== null && (typeof init.revocationDigest !== "string" || !DIGEST.test(init.revocationDigest))) {
      throw invalid("checkpoint revocation_digest must be a sha256 digest or null");
    }
    const dependencyFields = ["scope", "revision", "digest", "rbac_input_digest"];
    for (const item of init.policyDependencies) {
      if (!isRecord(item) || !exactKeys(item, dependencyFields)) {
        throw invalid("checkpoint policy_dependencies must be closed PolicyDependency records");
      }
    }
    this.snapshotId = init.snapshotId;
    this.policyRevision = init.policyRevision;
    this.policyHeadRevision = init.policyHeadRevision;
    this.contentDigest = init.contentDigest;
    this.compositionDigest = init.compositionDigest;
    this.rbacCompilerOwner = init.rbacCompilerOwner;
    this.rbacCompilerVersion = init.rbacCompilerVersion;
    this.rbacCompilerRevision = init.rbacCompilerRevision;
    this.rbacInputDigest = init.rbacInputDigest;
    this.policyDependencies = Object.freeze(init.policyDependencies.map((item) => Object.freeze(deepCopy(item))));
    this.identityRevision = init.identityRevision;
    this.identityEpoch = init.identityEpoch;
    this.trustRevision = init.trustRevision;
    this.trustEpoch = init.trustEpoch;
    this.registrationRevision = init.registrationRevision;
    this.revocationCursor = init.revocationCursor;
    this.revocationDigest = init.revocationDigest;
    this.snapshotDigest = init.snapshotDigest;
    this.headDigest = init.headDigest;
    Object.freeze(this);
  }

  toMapping(): RecordValue {
    return {
      schema: this.schema,
      version: this.version,
      snapshot_id: this.snapshotId,
      policy_revision: this.policyRevision.toString(),
      policy_head_revision: this.policyHeadRevision.toString(),
      content_digest: this.contentDigest,
      composition_digest: this.compositionDigest,
      rbac_compiler_owner: this.rbacCompilerOwner,
      rbac_compiler_version: this.rbacCompilerVersion,
      rbac_compiler_revision: this.rbacCompilerRevision.toString(),
      rbac_input_digest: this.rbacInputDigest,
      policy_dependencies: deepCopy(this.policyDependencies) as unknown,
      identity_revision: this.identityRevision.toString(),
      identity_epoch: this.identityEpoch.toString(),
      trust_revision: this.trustRevision.toString(),
      trust_epoch: this.trustEpoch.toString(),
      registration_revision: this.registrationRevision.toString(),
      revocation_cursor: this.revocationCursor,
      revocation_digest: this.revocationDigest,
      snapshot_digest: this.snapshotDigest,
      head_digest: this.headDigest,
    };
  }

  static fromMapping(value: unknown): PolicyRecoveryCheckpoint {
    if (!isRecord(value) || !exactKeys(value, CHECKPOINT_FIELDS)) {
      throw invalid("checkpoint must be the closed versioned record", "integrity_error");
    }
    if (value.schema !== CHECKPOINT_SCHEMA || value.version !== CHECKPOINT_VERSION) {
      throw invalid("unsupported PolicyRecoveryCheckpoint version", "integrity_error");
    }
    if (!Array.isArray(value.policy_dependencies)) {
      throw invalid("checkpoint policy_dependencies must be a list", "integrity_error");
    }
    return new PolicyRecoveryCheckpoint({
      snapshotId: value.snapshot_id as string,
      policyRevision: revisionString(value.policy_revision, "policy_revision"),
      policyHeadRevision: revisionString(value.policy_head_revision, "policy_head_revision"),
      contentDigest: value.content_digest as string,
      compositionDigest: value.composition_digest as string,
      rbacCompilerOwner: value.rbac_compiler_owner as string,
      rbacCompilerVersion: value.rbac_compiler_version as string,
      rbacCompilerRevision: revisionString(value.rbac_compiler_revision, "rbac_compiler_revision"),
      rbacInputDigest: value.rbac_input_digest as string,
      policyDependencies: value.policy_dependencies as RecordValue[],
      identityRevision: revisionString(value.identity_revision, "identity_revision"),
      identityEpoch: revisionString(value.identity_epoch, "identity_epoch"),
      trustRevision: revisionString(value.trust_revision, "trust_revision"),
      trustEpoch: revisionString(value.trust_epoch, "trust_epoch"),
      registrationRevision: revisionString(value.registration_revision, "registration_revision"),
      revocationCursor: value.revocation_cursor as string,
      revocationDigest: value.revocation_digest as string | null,
      snapshotDigest: value.snapshot_digest as string,
      headDigest: value.head_digest as string,
    });
  }
}

function persistedStateFrom(checkpoint: PolicyRecoveryCheckpoint | null): RecordValue {
  if (checkpoint === null) {
    return {
      highest_policy_revision: null,
      highest_policy_head_revision: null,
      highest_identity_revision: null,
      highest_identity_epoch: null,
      highest_trust_revision: null,
      highest_registration_revision: null,
      highest_revocation_cursor: null,
      highest_revocation_digest: null,
    };
  }
  // A digest-less checkpoint means no revocation entry has been applied yet
  // (e.g. an empty genesis RevocationPage). The frozen snapshot load
  // eight-field watermark requires cursor and digest to be null together,
  // while the checkpoint keeps the position cursor for compare/rollback.
  return {
    highest_policy_revision: checkpoint.policyRevision.toString(),
    highest_policy_head_revision: checkpoint.policyHeadRevision.toString(),
    highest_identity_revision: checkpoint.identityRevision.toString(),
    highest_identity_epoch: checkpoint.identityEpoch.toString(),
    highest_trust_revision: checkpoint.trustRevision.toString(),
    highest_registration_revision: checkpoint.registrationRevision.toString(),
    highest_revocation_cursor: checkpoint.revocationDigest === null ? null : checkpoint.revocationCursor,
    highest_revocation_digest: checkpoint.revocationDigest,
  };
}

function persistedHeadFrom(checkpoint: PolicyRecoveryCheckpoint | null): RecordValue | null {
  if (checkpoint === null) return null;
  return {
    snapshot_id: checkpoint.snapshotId,
    head_digest: checkpoint.headDigest,
    identity_revision: checkpoint.identityRevision.toString(),
    identity_epoch: checkpoint.identityEpoch.toString(),
    policy_revision: checkpoint.policyRevision.toString(),
    policy_head_revision: checkpoint.policyHeadRevision.toString(),
    trust_revision: checkpoint.trustRevision.toString(),
    registration_revision: checkpoint.registrationRevision.toString(),
    revocation_cursor: checkpoint.revocationCursor,
  };
}

// --------------------------------------------------------------------------- //
// Verified snapshot view
// --------------------------------------------------------------------------- //
export interface EffectiveNowProvider {
  (): Date;
}

const IDENTITY_KEYS: ReadonlyArray<readonly [string, string, string]> = [
  ["clients", "clients", "mapping_id"],
  ["callers", "callers", "caller_id"],
  ["users", "users", "user_id"],
  ["memberships", "memberships", "membership_id"],
  ["sessions", "sessions", "session_id"],
  ["delegations", "delegations", "delegation_id"],
];

export class VerifiedPolicySnapshot {
  readonly #head: RecordValue;
  readonly #content: RecordValue;
  readonly #checkpoint: PolicyRecoveryCheckpoint;
  readonly #envelopeDigest: string;
  readonly #contentDigest: string;
  readonly #attestationId: string;
  readonly #issuedAt: Date;
  readonly #validUntil: Date;
  readonly #maxStaleMs: number;
  readonly #effectiveNow: EffectiveNowProvider;
  readonly #effectiveActions: Record<string, RecordValue>;
  readonly #manifestEntries: Record<string, RecordValue>;
  readonly #identityRecords: Record<string, Record<string, RecordValue>>;
  readonly #orgUnits: Record<string, RecordValue>;
  readonly #resourceDescriptors: Record<string, RecordValue>;

  constructor(init: {
    head: RecordValue; content: RecordValue; checkpoint: PolicyRecoveryCheckpoint;
    envelopeDigest: string; contentDigest: string; attestationId: string;
    issuedAt: Date; validUntil: Date; maxStaleMs: number; effectiveNow: EffectiveNowProvider;
  }) {
    if (!(init.checkpoint instanceof PolicyRecoveryCheckpoint)) throw invalid("checkpoint must be PolicyRecoveryCheckpoint", "integrity_error");
    const head = deepCopy(init.head);
    const content = deepCopy(init.content);
    const contentMaterial = snapshotContentDigest(content);
    if (contentMaterial.digest !== head.snapshot_digest) {
      throw invalid("snapshot head digest differs from SnapshotContent", "integrity_error");
    }
    if (init.contentDigest !== head.snapshot_digest) {
      throw invalid("snapshot content digest differs from head snapshot_digest", "integrity_error");
    }
    if (typeof init.envelopeDigest !== "string" || !DIGEST.test(init.envelopeDigest)) {
      throw invalid("envelope_digest must be a sha256 digest");
    }
    if (typeof init.attestationId !== "string" || init.attestationId.length === 0 || init.attestationId.length > 128) {
      throw invalid("attestation_id must be a bounded non-empty string");
    }
    if (!(init.issuedAt instanceof Date) || !(init.validUntil instanceof Date) || init.issuedAt.getTime() >= init.validUntil.getTime()) {
      throw invalid("material validity window is empty", "integrity_error");
    }
    nonNegativeInteger(init.maxStaleMs, "max_stale_ms");
    if (typeof init.effectiveNow !== "function") throw invalid("effective_now must be a callable");
    this.#head = head;
    this.#content = content;
    this.#checkpoint = init.checkpoint;
    this.#envelopeDigest = init.envelopeDigest;
    this.#contentDigest = init.contentDigest;
    this.#attestationId = init.attestationId;
    this.#issuedAt = new Date(init.issuedAt.getTime());
    this.#validUntil = new Date(init.validUntil.getTime());
    this.#maxStaleMs = init.maxStaleMs;
    this.#effectiveNow = init.effectiveNow;
    const bundle = content.policy_bundle as RecordValue;
    const effectiveActions: Record<string, RecordValue> = {};
    for (const descriptor of bundle.effective_actions as RecordValue[]) {
      effectiveActions[descriptor.action as string] = deepCopy(descriptor);
    }
    this.#effectiveActions = effectiveActions;
    const registration = content.registration_snapshot as RecordValue;
    const manifestEntries: Record<string, RecordValue> = {};
    for (const entry of registration.entries as RecordValue[]) {
      if (entry.subject_type === "MANIFEST") manifestEntries[entry.subject_digest as string] = deepCopy(entry);
    }
    this.#manifestEntries = manifestEntries;
    const identity = content.identity_snapshot as RecordValue;
    const records: Record<string, Record<string, RecordValue>> = {};
    for (const [kind, key, field] of IDENTITY_KEYS) {
      const map: Record<string, RecordValue> = {};
      for (const record of identity[key] as RecordValue[]) map[record[field] as string] = deepCopy(record);
      records[kind] = map;
    }
    this.#identityRecords = records;
    const orgUnits: Record<string, RecordValue> = {};
    for (const unit of identity.org_units as RecordValue[]) {
      orgUnits[`${unit.tenant_id as string}\u0000${unit.org_unit_id as string}`] = deepCopy(unit);
    }
    this.#orgUnits = orgUnits;
    const resources: Record<string, RecordValue> = {};
    for (const entry of registration.entries as RecordValue[]) {
      if (entry.subject_type !== "MANIFEST") continue;
      const descriptor = entry.descriptor as RecordValue;
      for (const resource of (descriptor.resources as RecordValue[]) ?? []) {
        resources[`${entry.subject_digest as string}\u0000${resource.resource_type as string}`] = deepCopy(resource);
      }
    }
    this.#resourceDescriptors = resources;
  }

  get head(): RecordValue { return deepCopy(this.#head); }
  get content(): RecordValue { return deepCopy(this.#content); }
  get checkpoint(): PolicyRecoveryCheckpoint { return this.#checkpoint; }
  get envelopeDigest(): string { return this.#envelopeDigest; }
  get contentDigest(): string { return this.#contentDigest; }
  get snapshotId(): string { return this.#head.snapshot_id as string; }
  get attestationId(): string { return this.#attestationId; }
  get issuedAt(): Date { return new Date(this.#issuedAt.getTime()); }
  get validUntil(): Date { return new Date(this.#validUntil.getTime()); }
  get maxStaleMs(): number { return this.#maxStaleMs; }
  get policyBundle(): RecordValue { return deepCopy(this.#content.policy_bundle as RecordValue); }
  get identitySnapshot(): RecordValue { return deepCopy(this.#content.identity_snapshot as RecordValue); }
  get registrationSnapshot(): RecordValue { return deepCopy(this.#content.registration_snapshot as RecordValue); }
  get trustBundle(): RecordValue { return deepCopy(this.#content.trust_bundle as RecordValue); }
  get revocationPage(): RecordValue { return deepCopy(this.#content.revocation_page as RecordValue); }

  effectiveNow(): Date {
    const value = this.#effectiveNow();
    if (!(value instanceof Date) || !Number.isFinite(value.getTime())) {
      throw invalid("effective_now provider must return a Date");
    }
    return new Date(value.getTime());
  }

  effectiveAction(action: string): RecordValue | null {
    const found = this.#effectiveActions[action];
    return found === undefined ? null : deepCopy(found);
  }

  effectiveActions(): RecordValue[] {
    return Object.values(this.#effectiveActions).map((item) => deepCopy(item));
  }

  rules(): RecordValue[] {
    return ((this.#content.policy_bundle as RecordValue).rules as RecordValue[]).map((rule) => deepCopy(rule));
  }

  manifestEntry(manifestDigestValue: string): RecordValue | null {
    const found = this.#manifestEntries[manifestDigestValue];
    return found === undefined ? null : deepCopy(found);
  }

  manifestEntryForAction(action: string): RecordValue | null {
    const descriptor = this.#effectiveActions[action];
    if (descriptor === undefined) return null;
    return this.manifestEntry(descriptor.manifest_digest as string);
  }

  resourceDescriptorForAction(action: string): RecordValue | null {
    const descriptor = this.#effectiveActions[action];
    if (descriptor === undefined) return null;
    const found = this.#resourceDescriptors[`${descriptor.manifest_digest as string}\u0000${descriptor.resource_type as string}`];
    return found === undefined ? null : deepCopy(found);
  }

  resourceAttributeTypeMap(): Record<string, string> {
    const resources: RecordValue[] = [];
    for (const descriptor of Object.values(this.#effectiveActions)) {
      const resource = this.#resourceDescriptors[`${descriptor.manifest_digest as string}\u0000${descriptor.resource_type as string}`];
      if (resource === undefined) throw invalid("effective action has no signed ResourceDescriptor", "integrity_error");
      resources.push(resource);
    }
    return bundleResourceAttributeTypeMap(resources);
  }

  identityRecord(kind: string, key: string): RecordValue | null {
    const records = this.#identityRecords[kind];
    if (records === undefined) throw invalid(`unknown identity record kind: ${kind}`);
    const found = records[key];
    return found === undefined ? null : deepCopy(found);
  }

  orgUnitRecord(tenantId: string, orgUnitId: string): RecordValue | null {
    const found = this.#orgUnits[`${tenantId}\u0000${orgUnitId}`];
    return found === undefined ? null : deepCopy(found);
  }

  orgUnitRecords(): RecordValue[] {
    return Object.values(this.#orgUnits).map((item) => deepCopy(item));
  }

  materials(): RecordValue {
    const checkpoint = this.#checkpoint;
    return {
      snapshot_id: checkpoint.snapshotId,
      policy_revision: Number(checkpoint.policyRevision),
      content_digest: checkpoint.contentDigest,
      composition_digest: checkpoint.compositionDigest,
      rbac_compiler_owner: checkpoint.rbacCompilerOwner,
      rbac_compiler_version: checkpoint.rbacCompilerVersion,
      rbac_compiler_revision: Number(checkpoint.rbacCompilerRevision),
      rbac_input_digest: checkpoint.rbacInputDigest,
      policy_attestation_id: this.#attestationId,
      issued_at: new Date(this.#issuedAt.getTime()),
      trust_revision: Number(checkpoint.trustRevision),
      identity_revision: Number(checkpoint.identityRevision),
      identity_epoch: Number(checkpoint.identityEpoch),
      registration_revision: Number(checkpoint.registrationRevision),
      revocation_cursor: checkpoint.revocationCursor,
    };
  }
}

interface AcceptedMaterial {
  head: RecordValue;
  content: RecordValue;
  attestation: RecordValue;
  attestationRequest: RecordValue;
  checkpoint: PolicyRecoveryCheckpoint;
  envelopeBytes: Uint8Array;
  envelopeDigest: string;
  contentDigest: string;
  attestationId: string;
  issuedAt: Date;
  validUntil: Date;
  maxStaleMs: number;
  verifiedKid: string;
  verifiedRootId: string;
  verifiedRootRevision: bigint;
}

function buildEnvelopeBytes(head: RecordValue, content: RecordValue, checkpoint: PolicyRecoveryCheckpoint): Uint8Array {
  return canonicalize({
    schema: ENVELOPE_SCHEMA,
    sdk_version: SDK_VERSION,
    snapshot_head: deepCopy(head),
    snapshot_content: deepCopy(content),
    policy_recovery_checkpoint: checkpoint.toMapping(),
  });
}

function parseEnvelope(envelopeBytes: Uint8Array): [RecordValue, RecordValue, PolicyRecoveryCheckpoint] {
  if (!(envelopeBytes instanceof Uint8Array) || envelopeBytes.length === 0) {
    throw invalid("policy material envelope must be non-empty bytes", "integrity_error");
  }
  let envelope: unknown;
  try {
    envelope = JSON.parse(Buffer.from(envelopeBytes).toString("utf8"));
  } catch {
    throw invalid("policy material envelope is not canonical JSON", "integrity_error");
  }
  if (!isRecord(envelope) || !exactKeys(envelope, ENVELOPE_FIELDS)) {
    throw invalid("policy material envelope is not the closed versioned object", "integrity_error");
  }
  if (envelope.schema !== ENVELOPE_SCHEMA || envelope.sdk_version !== SDK_VERSION) {
    throw invalid("unsupported policy material envelope schema or sdk_version", "integrity_error");
  }
  const head = envelope.snapshot_head;
  const content = envelope.snapshot_content;
  if (!isRecord(head) || !isRecord(content)) {
    throw invalid("envelope snapshot head/content must be objects", "integrity_error");
  }
  if (!same(canonicalize(envelope), envelopeBytes)) {
    throw invalid("policy material envelope is not canonical JSON", "integrity_error");
  }
  try {
    validateSnapshotHead(head, {
      snapshotContent: content,
      trustBundle: content.trust_bundle,
      effectiveNow: new Date(0),
    });
  } catch (error) {
    // Head/component binding must fail closed; signature time checks are re-applied at acceptance.
    if (!isContractError(error) || !["snapshot_stale", "unauthenticated"].includes(errorCodeOf(error))) {
      throw invalid(`envelope head/content binding failed: ${isContractError(error) ? error.message : String(error)}`, "integrity_error");
    }
  }
  const contentMaterial = snapshotContentDigest(content);
  if (contentMaterial.digest !== head.snapshot_digest) {
    throw invalid("envelope content digest differs from head snapshot_digest", "integrity_error");
  }
  if (head.snapshot_digest !== contentMaterial.digest) {
    throw invalid("envelope head digest differs from SnapshotContent", "integrity_error");
  }
  const checkpoint = PolicyRecoveryCheckpoint.fromMapping(envelope.policy_recovery_checkpoint);
  const bundle = content.policy_bundle as RecordValue;
  const mismatches = [
    checkpoint.snapshotId !== head.snapshot_id,
    checkpoint.policyRevision !== revisionString(head.policy_revision, "policy_revision"),
    checkpoint.policyHeadRevision !== revisionString(head.policy_head_revision, "policy_head_revision"),
    checkpoint.contentDigest !== head.snapshot_digest,
    checkpoint.compositionDigest !== bundle.composition_digest,
    checkpoint.rbacCompilerOwner !== bundle.rbac_compiler_owner,
    checkpoint.rbacCompilerVersion !== bundle.rbac_compiler_version,
    checkpoint.rbacCompilerRevision !== revisionString(bundle.rbac_compiler_revision, "rbac_compiler_revision"),
    checkpoint.rbacInputDigest !== bundle.rbac_input_digest,
    !same(deepCopy(checkpoint.policyDependencies), bundle.policy_dependencies),
    checkpoint.identityRevision !== revisionString(head.identity_revision, "identity_revision"),
    checkpoint.identityEpoch !== revisionString(head.identity_epoch, "identity_epoch"),
    checkpoint.trustRevision !== revisionString(head.trust_revision, "trust_revision"),
    checkpoint.registrationRevision !== revisionString(head.registration_revision, "registration_revision"),
    checkpoint.revocationCursor !== head.revocation_cursor,
    checkpoint.snapshotDigest !== head.snapshot_digest,
    checkpoint.headDigest !== head.head_digest,
  ];
  if (mismatches.some(Boolean)) {
    throw invalid("recovery checkpoint differs from the envelope snapshot head/content", "integrity_error");
  }
  return [head, content, checkpoint];
}

// --------------------------------------------------------------------------- //
// Bootstrap response and attestation structural verification
// --------------------------------------------------------------------------- //
function rootAuthorized(
  rootId: string,
  pinned: RecordValue,
  proofs: readonly RecordValue[],
  roots: Map<string, RecordValue>,
  effectiveNow: Date,
): boolean {
  if (rootId === pinned.root_id) return true;
  const frontier = new Map<string, [RecordValue, bigint]>();
  frontier.set(pinned.root_id as string, [pinned, revisionString(pinned.root_revision, "root_revision")]);
  for (let round = 0; round <= proofs.length; round += 1) {
    let advanced = false;
    for (const proof of proofs) {
      const oldRootId = proof.old_root_id as string;
      const newRootId = proof.new_root_id as string;
      if (!frontier.has(oldRootId) || frontier.has(newRootId)) continue;
      const [oldRoot, oldRevision] = frontier.get(oldRootId) as [RecordValue, bigint];
      if (revisionString(proof.old_root_revision, "old_root_revision") !== oldRevision) continue;
      const newRoot = roots.get(newRootId);
      if (newRoot === undefined) continue;
      verifyRootRotation(proof, {
        oldRootPublicJwk: oldRoot.public_key_jwk,
        newRootPublicJwk: newRoot.public_key_jwk,
        effectiveNow,
      });
      frontier.set(newRootId, [newRoot, revisionString(proof.new_root_revision, "new_root_revision")]);
      advanced = true;
      if (newRootId === rootId) return true;
    }
    if (!advanced) break;
  }
  return frontier.has(rootId);
}

function verifyBootstrapResponseSignature(
  response: RecordValue,
  trustBundle: RecordValue,
  pin: RecordValue,
  effectiveNow: Date,
): string {
  const signatures = response.signatures;
  if (!Array.isArray(signatures) || signatures.length === 0) {
    throw invalid("BootstrapResponse requires at least one signature", "unauthenticated");
  }
  const payload = Buffer.from(String(response.response_digest), "ascii");
  const roots = new Map<string, RecordValue>();
  for (const root of trustBundle.roots as RecordValue[]) roots.set(root.root_id as string, root);
  const pinned = roots.get(pin.root_id as string);
  if (pinned === undefined) throw invalid("pinned root is absent from the response TrustBundle", "unauthenticated");
  const keys = trustBundle.keys as RecordValue[];
  const failures: ContractError[] = [];
  for (const signature of signatures) {
    try {
      if (typeof signature !== "string" || signature.split(".").length !== 3) {
        throw invalid("BootstrapResponse signature is not compact JWS", "unauthenticated");
      }
      const [headerSegment, payloadSegment, signatureSegment] = signature.split(".") as [string, string, string];
      let header: unknown;
      try {
        header = JSON.parse(base64urlDecode(headerSegment, "protected header").toString("utf8"));
      } catch (error) {
        if (isContractError(error)) throw error;
        throw invalid("BootstrapResponse JWS header is not canonical JSON", "unauthenticated");
      }
      if (!isRecord(header) || !exactKeys(header, BOOTSTRAP_RESPONSE_SIGNATURE_HEADER)) {
        throw invalid("BootstrapResponse JWS header is not the closed bootstrap set", "unauthenticated");
      }
      if (header.alg !== "EdDSA" || header.contract_version !== "1.0" || header.typ !== BOOTSTRAP_RESPONSE_TYP) {
        throw invalid("BootstrapResponse JWS algorithm or type is not allowlisted", "unauthenticated");
      }
      if (header.response_digest !== response.response_digest) {
        throw invalid("BootstrapResponse JWS header response_digest mismatch", "unauthenticated");
      }
      if (!base64urlDecode(payloadSegment, "payload").equals(payload)) {
        throw invalid("BootstrapResponse JWS payload is not the response_digest binding", "integrity_error");
      }
      const kid = header.kid as string;
      const matches = keys.filter((key) => key.kid === kid);
      if (matches.length !== 1) throw invalid(`BootstrapResponse kid ${kid} does not resolve`, "unauthenticated");
      const key = matches[0] as RecordValue;
      const root = roots.get(key.root_id as string);
      if (
        root === undefined
        || !(key.usages as string[]).includes("CONTENT")
        || !(root.usages as string[]).includes("CONTENT")
      ) {
        throw invalid("BootstrapResponse signing key lacks CONTENT usage", "unauthenticated");
      }
      if (key.state !== "ACTIVE" || root.state === "REVOKED") {
        throw invalid("BootstrapResponse signing key or root is not active", "unauthenticated");
      }
      const start = parseTime(key.not_before, "key not_before");
      const end = parseTime(key.valid_until, "key valid_until");
      if (!(start.getTime() <= effectiveNow.getTime() && effectiveNow.getTime() < end.getTime())) {
        throw invalid("BootstrapResponse signing key is outside its validity window", "unauthenticated");
      }
      if (!rootAuthorized(key.root_id as string, pinned, trustBundle.root_rotation_proofs as RecordValue[], roots, effectiveNow)) {
        throw invalid("BootstrapResponse signing root is neither pinned nor rotation-authorized", "unauthenticated");
      }
      const verified = cryptoVerify(
        null,
        Buffer.from(`${headerSegment}.${payloadSegment}`, "ascii"),
        publicKeyFromJwk(key.public_key_jwk as RecordValue),
        base64urlDecode(signatureSegment, "signature"),
      );
      if (!verified) throw invalid("BootstrapResponse Ed25519 signature mismatch", "unauthenticated");
      return kid;
    } catch (error) {
      if (!isContractError(error) || !["unauthenticated", "integrity_error"].includes(errorCodeOf(error))) {
        throw error;
      }
      failures.push(error);
    }
  }
  throw invalid(
    `no trust key verified the BootstrapResponse signature: ${failures.map((item) => item.message).join("; ")}`,
    "unauthenticated",
  );
}

function validateAttestationBinding(
  attestationValue: unknown,
  options: {
    snapshotHead: RecordValue; snapshotContent: RecordValue; trustBundle: RecordValue; effectiveNow: Date;
  },
): string {
  // DEC-034 D-FS03-05: structure, signature, head and content binding only; no
  // AttestationRequest reconstruction and never a readiness basis.
  if (!isRecord(attestationValue)) throw invalid("PolicyAttestation must be an object");
  const attestation = attestationValue;
  const expectedFields = [
    "schema", "contract_version", "attestation_id", "snapshot_id", "scope", "issued_at", "not_before",
    "valid_until", "max_stale_ms", "content_digest", "component_digests", "head", "request_id",
    "workload_id", "nonce", "request_digest", "attestation_digest", "signatures",
  ];
  if (!exactKeys(attestation, expectedFields)) throw invalid("PolicyAttestation is not the closed object");
  if (attestation.schema !== "omni.foundation.policy-attestation.v1" || attestation.contract_version !== "1.0") {
    throw invalid("PolicyAttestation schema or contract_version is not supported");
  }
  const scope = attestation.scope as RecordValue;
  if (!isRecord(scope)) throw invalid("PolicyAttestation scope must be an object");
  validateScopeShape(scope);
  const content = options.snapshotContent;
  const trustBundle = options.trustBundle;
  const body: RecordValue = deepCopy(attestation);
  delete body.attestation_digest;
  delete body.signatures;
  const domainDigest = (domain: string, value: unknown): string => {
    const input = Buffer.concat([
      Buffer.from(domain, "utf8"),
      Buffer.from([0]),
      Buffer.from(canonicalize(value)),
    ]);
    return `sha256:${createHash("sha256").update(input).digest("hex")}`;
  };
  if (domainDigest(POLICY_ATTESTATION_DOMAIN, body) !== attestation.attestation_digest) {
    throw invalid("attestation_digest does not match the PolicyAttestation preimage", "integrity_error");
  }
  const expectedComponents = componentDigests(content);
  const components = attestation.component_digests as RecordValue;
  if (!isRecord(components) || !exactKeys(components, Object.keys(expectedComponents))) {
    throw invalid("component_digests must carry exactly the five component digests");
  }
  if (!same(components, expectedComponents)) {
    throw invalid("attestation component_digests differ from SnapshotContent", "integrity_error");
  }
  if (attestation.content_digest !== domainDigest(snapshotDomains.snapshotContent, content)) {
    throw invalid("attestation content_digest binds a different SnapshotContent", "context_mismatch");
  }
  const signatures = attestation.signatures;
  if (!Array.isArray(signatures) || signatures.length === 0) {
    throw invalid("PolicyAttestation requires at least one signature", "unauthenticated");
  }
  const roots = new Map<string, RecordValue>();
  for (const root of trustBundle.roots as RecordValue[]) roots.set(root.root_id as string, root);
  let verifiedKid: string | null = null;
  for (const signature of signatures) {
    try {
      if (typeof signature !== "string" || signature.split(".").length !== 3) {
        throw invalid("PolicyAttestation signature is not compact JWS", "unauthenticated");
      }
      const [headerSegment, payloadSegment, signatureSegment] = signature.split(".") as [string, string, string];
      const header = JSON.parse(base64urlDecode(headerSegment, "protected header").toString("utf8")) as RecordValue;
      const headerFields = ["alg", "kid", "typ", "contract_version", "digest_domain", "attestation_id"];
      if (!isRecord(header) || !exactKeys(header, headerFields)) throw invalid("PolicyAttestation JWS header is not closed", "unauthenticated");
      if (
        header.alg !== "EdDSA"
        || header.contract_version !== "1.0"
        || header.digest_domain !== POLICY_ATTESTATION_DOMAIN
        || header.typ !== POLICY_ATTESTATION_TYP
        || header.attestation_id !== attestation.attestation_id
      ) {
        throw invalid("PolicyAttestation JWS header does not match the signing purpose", "unauthenticated");
      }
      if (!base64urlDecode(payloadSegment, "payload").equals(Buffer.from(canonicalize(body)))) {
        throw invalid("PolicyAttestation JWS payload is not the canonical preimage", "integrity_error");
      }
      const kid = header.kid as string;
      const matches = (trustBundle.keys as RecordValue[]).filter((key) => key.kid === kid);
      if (matches.length !== 1) throw invalid("PolicyAttestation kid does not resolve", "unauthenticated");
      const key = matches[0] as RecordValue;
      const root = roots.get(key.root_id as string);
      if (
        root === undefined
        || !same(key.usages, ["ATTESTATION"])
        || key.state !== "ACTIVE"
        || root.state === "REVOKED"
        || !(root.usages as string[]).includes("ATTESTATION")
      ) {
        throw invalid("PolicyAttestation key is not a dedicated ACTIVE attestation key", "unauthenticated");
      }
      const start = parseTime(key.not_before, "key not_before");
      const end = parseTime(key.valid_until, "key valid_until");
      if (!(start.getTime() <= options.effectiveNow.getTime() && options.effectiveNow.getTime() < end.getTime())) {
        throw invalid("PolicyAttestation signing key is outside its validity window", "unauthenticated");
      }
      const verified = cryptoVerify(
        null,
        Buffer.from(`${headerSegment}.${payloadSegment}`, "ascii"),
        publicKeyFromJwk(key.public_key_jwk as RecordValue),
        base64urlDecode(signatureSegment, "signature"),
      );
      if (!verified) throw invalid("PolicyAttestation Ed25519 signature mismatch", "unauthenticated");
      verifiedKid = kid;
      break;
    } catch (error) {
      if (!isContractError(error) || !["unauthenticated", "integrity_error"].includes(errorCodeOf(error))) throw error;
    }
  }
  if (verifiedKid === null) throw invalid("no trust key verified the PolicyAttestation signature", "unauthenticated");
  validateSnapshotHead(attestation.head, {
    snapshotContent: content,
    trustBundle,
    effectiveNow: options.effectiveNow,
  });
  if (!same(attestation.head, options.snapshotHead)) {
    throw invalid("PolicyAttestation head differs from the bootstrap snapshot_head", "integrity_error");
  }
  const head = attestation.head as RecordValue;
  if (attestation.snapshot_id !== head.snapshot_id || !same(scope, head.scope)) {
    throw invalid("attestation snapshot identity differs from its head", "integrity_error");
  }
  const issued = parseTime(attestation.issued_at, "attestation issued_at");
  const notBefore = parseTime(attestation.not_before, "attestation not_before");
  const validUntil = parseTime(attestation.valid_until, "attestation valid_until");
  if (
    notBefore.getTime() >= validUntil.getTime()
    || deltaMs(options.effectiveNow, issued) < -FUTURE_SKEW_MS
  ) {
    throw invalid("attestation time window is empty or issued in the future", "snapshot_stale");
  }
  if (
    options.effectiveNow.getTime() < notBefore.getTime()
    || options.effectiveNow.getTime() >= validUntil.getTime()
  ) {
    throw invalid("attestation is outside its validity window at effective_now", "snapshot_stale");
  }
  if (deltaMs(options.effectiveNow, issued) >= (attestation.max_stale_ms as number)) {
    throw invalid("attestation exceeds max_stale_ms at effective_now", "snapshot_stale");
  }
  return verifiedKid;
}

function validateBootstrapResponse(
  response: unknown,
  options: {
    requestId: string; requestNonce: string; workloadId: string; requestDigest: string;
    pinWire: RecordValue; minTrustRevision: bigint; effectiveNow: Date;
  },
): RecordValue {
  if (!isRecord(response)) throw invalid("BootstrapResponse must be an object");
  if (!exactKeys(response, BOOTSTRAP_RESPONSE_FIELDS)) throw invalid("BootstrapResponse is not the closed response object");
  if (response.schema !== "omni.foundation.bootstrap-response.v1" || response.contract_version !== "1.0") {
    throw invalid("BootstrapResponse schema or contract_version is not supported");
  }
  if (response.request_id !== options.requestId || response.nonce !== options.requestNonce) {
    throw invalid("BootstrapResponse does not echo the bootstrap request identity", "context_mismatch");
  }
  if (response.workload_id !== options.workloadId) {
    throw invalid("BootstrapResponse workload_id differs from the request", "context_mismatch");
  }
  if (response.request_digest !== options.requestDigest) {
    throw invalid("BootstrapResponse request_digest differs from the request digest", "context_mismatch");
  }
  const body: RecordValue = deepCopy(response);
  delete body.response_digest;
  delete body.signatures;
  const digestInput = Buffer.concat([
    Buffer.from(BOOTSTRAP_RESPONSE_DOMAIN, "utf8"),
    Buffer.from([0]),
    Buffer.from(canonicalize(body)),
  ]);
  if (response.response_digest !== `sha256:${createHash("sha256").update(digestInput).digest("hex")}`) {
    throw invalid("BootstrapResponse response_digest does not match the response body", "integrity_error");
  }
  const trustBundle = response.trust_bundle as RecordValue;
  validateBootstrapPin(options.pinWire, { trustBundle, effectiveNow: options.effectiveNow });
  if (revisionString(trustBundle.trust_revision, "trust_revision") < options.minTrustRevision) {
    throw invalid("TrustBundle trust_revision is below min_trust_revision", "revision_conflict");
  }
  const content = response.snapshot_content as RecordValue;
  if (!same(trustBundle, content.trust_bundle)) {
    throw invalid("BootstrapResponse trust_bundle differs from SnapshotContent.trust_bundle", "integrity_error");
  }
  checkSdkMinVersion(response.sdk_min_version);
  const issued = parseTime(response.issued_at, "response issued_at");
  const valid = parseTime(response.valid_until, "response valid_until");
  if (issued.getTime() >= valid.getTime()) throw invalid("BootstrapResponse time window is empty", "integrity_error");
  if (deltaMs(options.effectiveNow, issued) < -FUTURE_SKEW_MS) {
    throw invalid("BootstrapResponse issued_at is in the future", "snapshot_stale");
  }
  if (options.effectiveNow.getTime() >= valid.getTime()) {
    throw invalid("BootstrapResponse is outside its validity window at effective_now", "snapshot_stale");
  }
  verifyBootstrapResponseSignature(response, trustBundle, options.pinWire, options.effectiveNow);
  validateAttestationBinding(response.policy_attestation, {
    snapshotHead: response.snapshot_head as RecordValue,
    snapshotContent: content,
    trustBundle,
    effectiveNow: options.effectiveNow,
  });
  return response;
}

// --------------------------------------------------------------------------- //
// FS-03 acceptance checks
// --------------------------------------------------------------------------- //
function policyApprovalRequired(bundle: RecordValue, action: string): boolean {
  return (bundle.rules as RecordValue[]).some(
    (rule) => rule.effect === "APPROVAL_REQUIRED" && (rule.actions as string[]).includes(action),
  );
}

// Bundle-wide RESOURCE_ATTRIBUTE type map derived from the signed
// ResourceDescriptors the bundle references; a name declared with two
// different types is ambiguous and rejected fail-closed.
function bundleResourceAttributeTypeMap(resources: Iterable<RecordValue>): Record<string, string> {
  const typeMap: Record<string, string> = {};
  for (const resource of resources) {
    for (const attribute of resource.attributes as RecordValue[]) {
      const name = attribute.name as string;
      const declared = attribute.type as string;
      const existing = typeMap[name];
      if (existing !== undefined && existing !== declared) {
        throw invalid(`ResourceDescriptor attribute ${name} is declared with conflicting types`, "integrity_error");
      }
      typeMap[name] = declared;
    }
  }
  return typeMap;
}

function resourceAttributeNames(expression: unknown, names = new Set<string>()): Set<string> {
  if (!isRecord(expression)) return names;
  if (expression.kind === "ATTR") {
    if (expression.source === "RESOURCE_ATTRIBUTE") names.add(expression.name as string);
    return names;
  }
  for (const operand of (expression.args as unknown[]) ?? []) resourceAttributeNames(operand, names);
  return names;
}

function sourceFeatures(expression: unknown, features = new Set<string>()): Set<string> {
  if (!isRecord(expression)) return features;
  if (expression.kind === "ATTR") {
    if (expression.source === "RESOURCE_ATTRIBUTE") features.add("resource-attributes-v1");
    if (expression.source === "RESOURCE_INSTANCE") features.add("resource-instance-digest-v1");
    return features;
  }
  for (const operand of (expression.args as unknown[]) ?? []) sourceFeatures(operand, features);
  return features;
}

function enforceEffectiveActionCrossChecks(content: RecordValue, effectiveNow: Date): void {
  const bundle = content.policy_bundle as RecordValue;
  const registration = content.registration_snapshot as RecordValue;
  const entriesByManifest = new Map<string, RecordValue>();
  for (const entry of registration.entries as RecordValue[]) {
    if (entry.subject_type === "MANIFEST") entriesByManifest.set(entry.subject_digest as string, entry);
  }
  const descriptors = new Map<string, RecordValue>();
  for (const descriptor of bundle.effective_actions as RecordValue[]) {
    descriptors.set(descriptor.action as string, descriptor);
  }
  for (const [action, descriptor] of descriptors) {
    const manifestDigestValue = descriptor.manifest_digest as string;
    const entry = entriesByManifest.get(manifestDigestValue);
    const expectedSubjectId = `manifest-${manifestDigestValue.slice(7)}`;
    if (entry === undefined || entry.subject_id !== expectedSubjectId) {
      throw invalid(`EffectiveActionDescriptor ${action} references an uncovered Manifest`, "integrity_error");
    }
    if (entry.state !== "ACTIVE") throw invalid(`Manifest ${entry.subject_id as string} is not ACTIVE`, "integrity_error");
    const manifest = entry.descriptor as RecordValue;
    if (!isRecord(manifest) || manifestDigest(manifest) !== manifestDigestValue || manifest.manifest_digest !== manifestDigestValue) {
      throw invalid("Manifest descriptor digest differs from its registration subject digest", "integrity_error");
    }
    const requestAction = descriptor.approval_request_action;
    let approvalRequestEffective: RecordValue | undefined;
    if (descriptor.effective_category === "CRITICAL_APPROVAL") {
      if (typeof requestAction !== "string" || !descriptors.has(requestAction)) {
        throw invalid("CRITICAL_APPROVAL requires a covered approval request action", "integrity_error");
      }
      approvalRequestEffective = descriptors.get(requestAction);
    }
    const validation = validateEffectiveAction(descriptor, {
      manifest,
      policyApprovalRequired: policyApprovalRequired(bundle, action),
      approvalRequestEffective,
      effectiveNow: canonicalTime(effectiveNow),
    });
    if (validation.value.declared_category !== descriptor.declared_category) {
      throw invalid("declared_category must equal the Manifest ActionDescriptor", "integrity_error");
    }
    const actionResource = (manifest.actions as RecordValue[]).find((item) => item.action === action);
    if (actionResource === undefined) throw invalid(`Manifest for ${action} lacks the declared action`, "integrity_error");
  }
  const rules = bundle.rules as RecordValue[];
  for (const rule of rules) {
    for (const action of rule.actions as string[]) {
      if (!descriptors.has(action)) {
        throw invalid(`PolicyRule ${rule.rule_id as string} references an action without a descriptor`, "integrity_error");
      }
    }
    if (!(bundle.policy_dependencies as RecordValue[]).some((dependency) => same(dependency.scope, rule.source_scope))) {
      throw invalid("rule source_scope is not a bundle dependency", "integrity_error");
    }
  }
  const resourceDescriptors = new Map<string, RecordValue>();
  for (const [manifestDigestValue, entry] of entriesByManifest) {
    const manifest = entry.descriptor as RecordValue;
    for (const resource of (manifest.resources as RecordValue[]) ?? []) {
      const key = `${manifestDigestValue}\u0000${resource.resource_type as string}`;
      if (resourceDescriptors.has(key)) throw invalid("Manifest declares duplicate resource descriptors", "integrity_error");
      resourceDescriptors.set(key, resource);
    }
  }
  for (const [action, descriptor] of descriptors) {
    const key = `${descriptor.manifest_digest as string}\u0000${descriptor.resource_type as string}`;
    if (!resourceDescriptors.has(key)) throw invalid(`ResourceDescriptor is missing for ${action}`, "integrity_error");
  }
  const bundleTypeMap = bundleResourceAttributeTypeMap(
    [...descriptors.values()].map((descriptor) =>
      resourceDescriptors.get(`${descriptor.manifest_digest as string}\u0000${descriptor.resource_type as string}`) as RecordValue),
  );
  const ruleActions = new Set<string>();
  for (const rule of rules) {
    for (const action of rule.actions as string[]) {
      ruleActions.add(action);
      const descriptor = descriptors.get(action) as RecordValue;
      const resource = resourceDescriptors.get(`${descriptor.manifest_digest as string}\u0000${descriptor.resource_type as string}`) as RecordValue;
      const declared: Record<string, string> = {};
      for (const attribute of resource.attributes as RecordValue[]) {
        declared[attribute.name as string] = attribute.type as string;
      }
      const dataScopeNames = new Set((resource.data_scope_features as string[]).filter((item) => item !== "resource-instance-digest-v1"));
      for (const feature of dataScopeNames) {
        if (!Object.hasOwn(declared, feature)) throw invalid("data_scope_features names an undeclared attribute", "integrity_error");
      }
      const conditionNames = resourceAttributeNames(rule.conditions);
      if ([...conditionNames].some((name) => !Object.hasOwn(declared, name))) {
        throw invalid(`rule ${rule.rule_id as string} references an undeclared RESOURCE_ATTRIBUTE`, "integrity_error");
      }
      const dataScope = rule.data_scope as RecordValue | null;
      if (dataScope !== null) {
        for (const name of resourceAttributeNames(dataScope.expression)) {
          if (!dataScopeNames.has(name)) {
            throw invalid(`rule ${rule.rule_id as string} DataScope references an attribute outside data_scope_features`, "integrity_error");
          }
        }
      }
      const features = new Set<string>([
        ...sourceFeatures(rule.conditions),
        ...(dataScope === null ? [] : sourceFeatures(dataScope.expression)),
      ]);
      if (features.has("resource-instance-digest-v1") && !(resource.data_scope_features as string[]).includes("resource-instance-digest-v1")) {
        throw invalid("RESOURCE_INSTANCE requires resource-instance-digest-v1 in data_scope_features", "integrity_error");
      }
    }
  }
  // Type-bound expression validation (T17 / plan 5.2 step 6): the same frozen
  // bundle normalization as Python _validate_decision_bundle, run with the
  // bundle-wide ResourceDescriptor type map.
  for (const action of ruleActions) validateLocalPepBundleBindings(bundle, bundleTypeMap, action);
}

function checkWorkloadManifestBinding(content: RecordValue, workloadId: string, manifestDigestValue: string): void {
  const registration = content.registration_snapshot as RecordValue;
  const workloads = (registration.entries as RecordValue[]).filter(
    (entry) => entry.subject_type === "WORKLOAD" && entry.subject_id === workloadId,
  );
  if (workloads.length !== 1) throw invalid("RegistrationSnapshot lacks the requesting workload entry", "integrity_error");
  const workload = workloads[0] as RecordValue;
  if (workload.state !== "ACTIVE") throw invalid("requesting workload is not ACTIVE", "integrity_error");
  if ((workload.descriptor as RecordValue).manifest_digest !== manifestDigestValue) {
    throw invalid("requesting workload descriptor manifest_digest differs from the configured Manifest", "integrity_error");
  }
}

function computeRevocationDigest(page: RecordValue, revocationCursor: string, previous: PolicyRecoveryCheckpoint | null): string | null {
  for (const entry of page.entries as RecordValue[]) {
    if (entry.cursor === revocationCursor) return String(entry.revocation_digest);
  }
  if (previous !== null && previous.revocationCursor === revocationCursor) return previous.revocationDigest;
  return null;
}

function compareCheckpoints(previous: PolicyRecoveryCheckpoint | null, candidate: PolicyRecoveryCheckpoint): void {
  if (previous === null) return;
  if (candidate.trustEpoch !== previous.trustEpoch) {
    throw invalid("recovery checkpoint trust_epoch changed without a re-pin", "revision_conflict");
  }
  const levels: ReadonlyArray<readonly [string, bigint, bigint]> = [
    ["policy_revision", previous.policyRevision, candidate.policyRevision],
    ["policy_head_revision", previous.policyHeadRevision, candidate.policyHeadRevision],
    ["identity_revision", previous.identityRevision, candidate.identityRevision],
    ["identity_epoch", previous.identityEpoch, candidate.identityEpoch],
    ["trust_revision", previous.trustRevision, candidate.trustRevision],
    ["registration_revision", previous.registrationRevision, candidate.registrationRevision],
  ];
  for (const [label, old, next] of levels) {
    if (next < old) throw invalid(`recovery checkpoint ${label} regressed`, "snapshot_stale");
  }
  if (previous.revocationCursor !== candidate.revocationCursor) {
    const [oldKey, oldSequence] = cursorParts(previous.revocationCursor);
    const [newKey, newSequence] = cursorParts(candidate.revocationCursor);
    if (newKey !== oldKey || newSequence < oldSequence) {
      throw invalid("recovery checkpoint revocation cursor regressed", "snapshot_stale");
    }
  }
  if (candidate.policyRevision === previous.policyRevision && candidate.policyHeadRevision === previous.policyHeadRevision) {
    if (
      candidate.contentDigest !== previous.contentDigest
      || candidate.snapshotDigest !== previous.snapshotDigest
      || candidate.headDigest !== previous.headDigest
      || candidate.compositionDigest !== previous.compositionDigest
      || candidate.rbacCompilerOwner !== previous.rbacCompilerOwner
      || candidate.rbacCompilerVersion !== previous.rbacCompilerVersion
      || candidate.rbacCompilerRevision !== previous.rbacCompilerRevision
      || candidate.rbacInputDigest !== previous.rbacInputDigest
      || !same(deepCopy(candidate.policyDependencies), deepCopy(previous.policyDependencies))
    ) {
      throw invalid("same policy revision cannot change content, compiler provenance or composition", "integrity_error");
    }
  }
  if (candidate.snapshotId === previous.snapshotId && candidate.headDigest !== previous.headDigest) {
    throw invalid("snapshot_id was reused for different head bytes", "integrity_error");
  }
  if (
    candidate.revocationCursor === previous.revocationCursor
    && previous.revocationDigest !== null
    && candidate.revocationDigest !== null
    && candidate.revocationDigest !== previous.revocationDigest
  ) {
    throw invalid("same revocation cursor cannot change its revocation digest", "integrity_error");
  }
}

function signingKid(attestation: RecordValue): string {
  const signatures = attestation.signatures;
  if (!Array.isArray(signatures) || signatures.length === 0) throw invalid("attestation carries no signature", "unauthenticated");
  for (const signature of signatures) {
    const headerSegment = String(signature).split(".")[0] as string;
    try {
      const header = JSON.parse(base64urlDecode(headerSegment, "protected header").toString("utf8")) as RecordValue;
      if (isRecord(header) && typeof header.kid === "string") return header.kid;
    } catch {
      continue;
    }
  }
  throw invalid("attestation signature carries no kid", "unauthenticated");
}

// --------------------------------------------------------------------------- //
// PolicySnapshotAuthority
// --------------------------------------------------------------------------- //
export class PolicySnapshotAuthority implements BootstrapAuthority {
  readonly config: PolicyMaterialConfig;
  readonly binding: PortBinding;
  readonly productionBacked: boolean;
  readonly #targetScope: RecordValue;
  readonly #anchored: AnchoredClock;
  #lastAttestation: RecordValue | null = null;
  #lastAccepted: AcceptedMaterial | null = null;

  constructor(config: PolicyMaterialConfig) {
    if (!(config instanceof PolicyMaterialConfig)) throw invalid("PolicySnapshotAuthority requires a PolicyMaterialConfig", "invalid_configuration");
    this.config = config;
    this.binding = new PortBinding(config.trustDomain, config.serviceId, config.workloadId);
    this.productionBacked = config.source.productionBacked === true;
    this.#targetScope = deepCopy(config.snapshotScope);
    this.#anchored = new AnchoredClock(config.clock);
  }

  async bootstrap(request: BootstrapRequest, options: { deadline: Deadline; cancellation: Cancellation }): Promise<VerifiedBootstrap> {
    this.#validateRequestBinding(request);
    options.cancellation.throwIfCancelled();
    const previousBundle = await this.#loadPreviousBundle(options.deadline, options.cancellation);
    const previousCheckpoint = this.#checkpointFromBundle(previousBundle);
    const wireRequest = this.#wireBootstrapRequest(request);
    const requestDigest = bootstrapRequestDigest(wireRequest).digest as string;
    const response = await this.#callSource(
      (argument, callOptions) => this.config.source.bootstrap(argument as RecordValue, callOptions),
      wireRequest,
      options.deadline,
      options.cancellation,
    );
    const anchor = this.#anchored.capture();
    const effectiveNow = this.#anchored.effectiveNow(anchor);
    try {
      const validated = validateBootstrapResponse(response, {
        requestId: request.requestId,
        requestNonce: request.nonce,
        workloadId: request.workloadId,
        requestDigest,
        pinWire: wireRequest.trust_pin as RecordValue,
        minTrustRevision: typeof request.minTrustRevision === "bigint" ? request.minTrustRevision : BigInt(request.minTrustRevision),
        effectiveNow,
      });
      const head = validated.snapshot_head as RecordValue;
      const content = validated.snapshot_content as RecordValue;
      const trustBundle = validated.trust_bundle as RecordValue;
      // D-FS03-05: bootstrap policy_attestation is structural only; readiness requires
      // a fresh AttestationRequest-bound attestation from the source.
      const attestationRequest = this.#attestationRequest(
        head.snapshot_id as string,
        request.workloadId,
        head.snapshot_digest as string,
      );
      const attestation = await this.#callSource(
        (argument, callOptions) => this.config.source.attest(argument as RecordValue, callOptions),
        attestationRequest,
        options.deadline,
        options.cancellation,
      );
      const assertAnchor = this.#anchored.capture();
      const assertEffectiveNow = this.#anchored.effectiveNow(assertAnchor);
      try {
        validatePolicyAttestation(attestation, {
          attestationRequest,
          snapshotContent: content,
          trustBundle,
          effectiveNow: assertEffectiveNow,
          previousAttestation: undefined,
          persistedHead: persistedHeadFrom(previousCheckpoint),
        });
        if (!same(attestation.head, head)) {
          throw invalid("fresh PolicyAttestation head differs from the bootstrap SnapshotHead", "integrity_error");
        }
        return this.#finalize({
          request,
          head,
          content,
          attestation,
          attestationRequest,
          trustBundle,
          pinWire: wireRequest.trust_pin as RecordValue,
          previousCheckpoint,
          previousBundle,
          effectiveNow: assertEffectiveNow,
          restarted: previousBundle !== null,
        });
      } finally {
        this.#anchored.discard(assertAnchor);
      }
    } finally {
      this.#anchored.discard(anchor);
    }
  }

  async refresh(request: BootstrapRequest, options: { deadline: Deadline; cancellation: Cancellation }): Promise<VerifiedBootstrap> {
    this.#validateRequestBinding(request);
    options.cancellation.throwIfCancelled();
    const previousBundle = await this.#loadPreviousBundle(options.deadline, options.cancellation);
    const previousCheckpoint = this.#checkpointFromBundle(previousBundle);
    const previousAttestation = this.#lastAttestation === null ? undefined : deepCopy(this.#lastAttestation);
    const head = await this.#callSource(
      (argument, callOptions) => this.config.source.head(argument as RecordValue, callOptions),
      this.#targetScope,
      options.deadline,
      options.cancellation,
    );
    if (!isRecord(head)) throw invalid("PolicySnapshotSource.head must return a SnapshotHead object", "integrity_error");
    validateScopeShape(head.scope as RecordValue);
    if (!same(head.scope, this.#targetScope)) {
      throw invalid("SnapshotHead scope differs from the configured snapshot_scope", "context_mismatch");
    }
    const snapshotId = head.snapshot_id;
    if (typeof snapshotId !== "string" || !ID.test(snapshotId)) {
      throw invalid("SnapshotHead snapshot_id is not a canonical id", "integrity_error");
    }
    let content: RecordValue | null = null;
    const accepted = this.#lastAccepted;
    if (accepted !== null && accepted.head.snapshot_id === snapshotId) {
      if (!same(accepted.head, head)) throw invalid("snapshot_id was reused for different head bytes", "integrity_error");
      content = deepCopy(accepted.content);
    }
    const attestationRequest = this.#attestationRequest(snapshotId, request.workloadId, head.snapshot_digest as string);
    const attestation = await this.#callSource(
      (argument, callOptions) => this.config.source.attest(argument as RecordValue, callOptions),
      attestationRequest,
      options.deadline,
      options.cancellation,
    );
    const anchor = this.#anchored.capture();
    const effectiveNow = this.#anchored.effectiveNow(anchor);
    try {
      if (content === null) {
        const downloaded = await this.#callSource(
          (argument, callOptions) => this.config.source.snapshot(argument as string, callOptions),
          snapshotId,
          options.deadline,
          options.cancellation,
        );
        if (!isRecord(downloaded)) throw invalid("PolicySnapshotSource.snapshot must return SnapshotContent", "integrity_error");
        content = downloaded;
      }
      const trustBundle = content.trust_bundle as RecordValue;
      validatePolicyAttestation(attestation, {
        attestationRequest,
        snapshotContent: content,
        trustBundle,
        effectiveNow,
        previousAttestation,
        persistedHead: persistedHeadFrom(previousCheckpoint),
      });
      if (!same(attestation.head, head)) {
        throw invalid("fresh PolicyAttestation head differs from the head returned by the source", "integrity_error");
      }
      const wireRequest = this.#wireBootstrapRequest(request);
      return this.#finalize({
        request,
        head,
        content,
        attestation,
        attestationRequest,
        trustBundle,
        pinWire: wireRequest.trust_pin as RecordValue,
        previousCheckpoint,
        previousBundle,
        effectiveNow,
        restarted: previousBundle !== null,
      });
    } finally {
      this.#anchored.discard(anchor);
    }
  }

  #validateRequestBinding(request: BootstrapRequest): void {
    if (!(request instanceof BootstrapRequest)) throw invalid("authority requires a BootstrapRequest");
    if (request.trustDomain !== this.config.trustDomain) {
      throw invalid("BootstrapRequest trust_domain differs from configuration", "integrity_error");
    }
    if (request.workloadId !== this.config.workloadId) {
      throw invalid("BootstrapRequest workload_id differs from configuration", "integrity_error");
    }
    if (request.contractVersion !== "1.0") throw invalid("only Contract 1.0 is accepted");
  }

  #wireBootstrapRequest(request: BootstrapRequest): RecordValue {
    const pin = request.rootPin;
    const wirePin = {
      trust_domain: pin.trustDomain,
      root_id: pin.rootId,
      min_root_revision: pin.minRootRevision,
      root_digest: pin.rootDigest,
      public_key_jwk: pin.publicKeyJwk,
      public_key_thumbprint: pin.publicKeyThumbprint,
    };
    const wire: RecordValue = {
      schema: "omni.foundation.bootstrap-request.v1",
      contract_version: "1.0",
      request_id: request.requestId,
      nonce: request.nonce,
      workload_id: request.workloadId,
      trust_pin: wirePin,
      snapshot_scope: deepCopy(this.#targetScope),
    };
    bootstrapRequestDigest(wire);
    return wire;
  }

  #attestationRequest(snapshotId: string, workloadId: string, knownContentDigest: string | null): RecordValue {
    const request: RecordValue = {
      schema: "omni.foundation.attestation-request.v1",
      contract_version: "1.0",
      snapshot_id: snapshotId,
      workload_id: workloadId,
      request_id: `req_${randomBytes(16).toString("hex")}`,
      nonce: randomBytes(24).toString("base64url"),
      known_content_digest: knownContentDigest,
    };
    attestationRequestDigest(request);
    return request;
  }

  async #callSource<T>(
    call: (argument: T, options: { deadline: Deadline; cancellation: Cancellation }) => Promise<unknown>,
    argument: T,
    deadline: Deadline,
    cancellation: Cancellation,
  ): Promise<RecordValue> {
    cancellation.throwIfCancelled();
    const started = this.#monotonic();
    let result: unknown;
    try {
      result = await call(argument, { deadline, cancellation });
    } catch (error) {
      if (isContractError(error)) throw error;
      throw contractError(
        error instanceof Error && error.name === "TimeoutError" ? "timeout" : "unavailable",
        `PolicySnapshotSource port raised ${error instanceof Error ? error.constructor.name : typeof error}`,
      );
    }
    const finished = this.#monotonic();
    if (finished < started) throw contractError("clock_regression", "PolicySnapshotSource monotonic clock moved backwards");
    cancellation.throwIfCancelled();
    deadline.ensureOpen(finished, cancellation);
    return result as RecordValue;
  }

  #monotonic(): bigint {
    const value = this.config.clock.monotonic();
    const asBig = typeof value === "bigint" ? value : BigInt(value);
    if (asBig < 0n) throw contractError("clock_regression", "monotonic clock must return non-negative integer nanoseconds");
    return asBig;
  }

  async #loadPreviousBundle(deadline: Deadline, cancellation: Cancellation): Promise<VerifiedMaterialBundle | null> {
    let stored: unknown;
    try {
      stored = await this.config.snapshotStore.load({ deadline, cancellation });
    } catch (error) {
      if (isContractError(error)) throw error;
      throw invalid("SnapshotStore load failed closed", "persistent_state_conflict");
    }
    cancellation.throwIfCancelled();
    if (stored === null) return null;
    if (!(stored instanceof VerifiedMaterialBundle)) {
      throw invalid("SnapshotStore returned an unverified snapshot type", "persistent_state_conflict");
    }
    return stored;
  }

  #checkpointFromBundle(bundle: VerifiedMaterialBundle | null): PolicyRecoveryCheckpoint | null {
    if (bundle === null) return null;
    try {
      const [, , checkpoint] = parseEnvelope(bundle.snapshotBytes);
      return checkpoint;
    } catch (error) {
      throw invalid(
        `persisted SDK-local material envelope is corrupted or unsupported: ${isContractError(error) ? error.message : String(error)}`,
        "persistent_state_conflict",
      );
    }
  }

  #finalize(input: {
    request: BootstrapRequest; head: RecordValue; content: RecordValue; attestation: RecordValue;
    attestationRequest: RecordValue; trustBundle: RecordValue; pinWire: RecordValue;
    previousCheckpoint: PolicyRecoveryCheckpoint | null; previousBundle: VerifiedMaterialBundle | null;
    effectiveNow: Date; restarted: boolean;
  }): VerifiedBootstrap {
    const { request, head, content, attestation, attestationRequest, trustBundle, pinWire, previousCheckpoint, previousBundle } = input;
    const effectiveNow = input.effectiveNow;
    if (!same(head.scope, this.#targetScope)) {
      throw invalid("SnapshotHead scope differs from the configured snapshot_scope", "context_mismatch");
    }
    validateBootstrapPin(pinWire, { trustBundle, effectiveNow });
    if (revisionString(trustBundle.trust_revision, "trust_revision") < (typeof request.minTrustRevision === "bigint" ? request.minTrustRevision : BigInt(request.minTrustRevision))) {
      throw invalid("TrustBundle trust_revision is below min_trust_revision", "revision_conflict");
    }
    if (!same(trustBundle, content.trust_bundle)) {
      throw invalid("external TrustBundle differs from SnapshotContent.trust_bundle", "integrity_error");
    }
    enforceEffectiveActionCrossChecks(content, effectiveNow);
    checkWorkloadManifestBinding(content, request.workloadId, request.manifestDigest);
    const loaded = loadSnapshot({
      snapshotHead: head,
      snapshotContent: content,
      policyAttestation: attestation,
      attestationRequest,
      persistedState: persistedStateFrom(previousCheckpoint),
      trustBundle,
      effectiveNow,
      process: { restarted: input.restarted, monotonic_anchor: true },
    });
    if (!same(loaded.head, head)) throw invalid("loaded head differs from the supplied SnapshotHead", "integrity_error");
    const bundle = content.policy_bundle as RecordValue;
    const identity = content.identity_snapshot as RecordValue;
    const page = content.revocation_page as RecordValue;
    const contentDigest = snapshotContentDigest(content).digest as string;
    const revocationDigest = computeRevocationDigest(page, loaded.revocationCursor, previousCheckpoint);
    const checkpoint = new PolicyRecoveryCheckpoint({
      snapshotId: head.snapshot_id as string,
      policyRevision: revisionString(head.policy_revision, "policy_revision"),
      policyHeadRevision: revisionString(head.policy_head_revision, "policy_head_revision"),
      contentDigest,
      compositionDigest: bundle.composition_digest as string,
      rbacCompilerOwner: bundle.rbac_compiler_owner as string,
      rbacCompilerVersion: bundle.rbac_compiler_version as string,
      rbacCompilerRevision: revisionString(bundle.rbac_compiler_revision, "rbac_compiler_revision"),
      rbacInputDigest: bundle.rbac_input_digest as string,
      policyDependencies: deepCopy(bundle.policy_dependencies as RecordValue[]),
      identityRevision: revisionString(head.identity_revision, "identity_revision"),
      identityEpoch: revisionString(head.identity_epoch, "identity_epoch"),
      trustRevision: revisionString(head.trust_revision, "trust_revision"),
      trustEpoch: BigInt(request.trustEpoch),
      registrationRevision: revisionString(head.registration_revision, "registration_revision"),
      revocationCursor: loaded.revocationCursor,
      revocationDigest,
      snapshotDigest: head.snapshot_digest as string,
      headDigest: head.head_digest as string,
    });
    compareCheckpoints(previousCheckpoint, checkpoint);
    const envelopeBytes = buildEnvelopeBytes(head, content, checkpoint);
    if (envelopeBytes.length > this.config.limits.maxEnvelopeBytes) {
      throw invalid("policy material envelope exceeds max_envelope_bytes", "limit_exceeded");
    }
    const envelopeDigest = sha256DigestHex(envelopeBytes);
    const issuedAt = parseTime(attestation.issued_at, "attestation issued_at");
    const validUntil = new Date(Math.min(
      parseTime(attestation.valid_until, "attestation valid_until").getTime(),
      parseTime(bundle.valid_until, "policy bundle valid_until").getTime(),
      parseTime(trustBundle.valid_until, "trust bundle valid_until").getTime(),
      parseTime(identity.valid_until, "identity snapshot valid_until").getTime(),
    ));
    const maxStaleMs = Math.min(
      attestation.max_stale_ms as number,
      bundle.max_stale_ms as number,
      trustBundle.max_stale_ms as number,
      identity.max_stale_ms as number,
    );
    if (issuedAt.getTime() >= validUntil.getTime()) throw invalid("effective material validity window is empty", "snapshot_stale");
    if (previousBundle !== null) {
      if (
        attestation.attestation_id === previousBundle.attestationId
        || issuedAt.getTime() <= previousBundle.issuedAt.getTime()
      ) {
        throw invalid("refresh reused an attestation id or did not advance issued_at", "integrity_error");
      }
    }
    const pinId = pinWire.root_id as string;
    const roots = new Map<string, RecordValue>();
    for (const root of trustBundle.roots as RecordValue[]) roots.set(root.root_id as string, root);
    const pinned = roots.get(pinId);
    if (pinned === undefined) throw invalid("pinned root is absent from the accepted TrustBundle", "unauthenticated");
    const signerKid = signingKid(attestation);
    const keys = new Map<string, RecordValue>();
    for (const key of trustBundle.keys as RecordValue[]) keys.set(key.kid as string, key);
    const signerKey = keys.get(signerKid);
    if (signerKey === undefined) throw invalid("attestation signing key is absent from the accepted TrustBundle", "unauthenticated");
    const verifiedRoot = roots.get(signerKey.root_id as string);
    if (verifiedRoot === undefined) throw invalid("attestation signing root is absent from the accepted TrustBundle", "unauthenticated");
    const manifestCapabilities = new Set<string>();
    for (const entry of (content.registration_snapshot as RecordValue).entries as RecordValue[]) {
      if (entry.subject_type === "MANIFEST") {
        for (const capability of ((entry.descriptor as RecordValue).required_capabilities as string[]) ?? []) {
          manifestCapabilities.add(capability);
        }
      }
    }
    const capabilities = new Set<string>();
    for (const capability of request.requiredCapabilities) {
      if (manifestCapabilities.has(capability)) capabilities.add(capability);
    }
    const watermark = new SnapshotWatermark({
      policyRevision: checkpoint.policyRevision,
      policyHeadRevision: checkpoint.policyHeadRevision,
      identityRevision: checkpoint.identityRevision,
      identityEpoch: checkpoint.identityEpoch,
      trustRevision: checkpoint.trustRevision,
      trustEpoch: checkpoint.trustEpoch,
      registrationRevision: checkpoint.registrationRevision,
      revocationOrdinal: cursorParts(checkpoint.revocationCursor)[1],
      digest: envelopeDigest,
    });
    const evidence = new VerifiedBootstrap({
      requestId: request.requestId,
      nonce: request.nonce,
      trustDomain: request.trustDomain,
      pinnedRootId: pinId,
      pinnedRootRevision: revisionString(pinned.root_revision, "root_revision"),
      pinnedRootDigest: pinWire.root_digest as string,
      pinnedRootThumbprint: pinWire.public_key_thumbprint as string,
      verifiedRootId: verifiedRoot.root_id as string,
      verifiedRootRevision: revisionString(verifiedRoot.root_revision, "root_revision"),
      trustRevision: checkpoint.trustRevision,
      trustEpoch: checkpoint.trustEpoch,
      manifestDigest: request.manifestDigest,
      attestationId: attestation.attestation_id as string,
      issuedAt,
      validUntil,
      maxStaleMs,
      capabilities,
      watermark,
      snapshotBytes: envelopeBytes,
      snapshotDigest: envelopeDigest,
    });
    const accepted: AcceptedMaterial = {
      head: deepCopy(head),
      content: deepCopy(content),
      attestation: deepCopy(attestation),
      attestationRequest: deepCopy(attestationRequest),
      checkpoint,
      envelopeBytes,
      envelopeDigest,
      contentDigest,
      attestationId: attestation.attestation_id as string,
      issuedAt,
      validUntil,
      maxStaleMs,
      verifiedKid: signerKid,
      verifiedRootId: verifiedRoot.root_id as string,
      verifiedRootRevision: revisionString(verifiedRoot.root_revision, "root_revision"),
    };
    this.#lastAttestation = deepCopy(attestation);
    this.#lastAccepted = accepted;
    return evidence;
  }

  /** Test/diagnostic view of the last accepted material (no I/O). */
  get lastAccepted(): { verifiedRootId: string; verifiedKid: string } | null {
    return this.#lastAccepted === null
      ? null
      : { verifiedRootId: this.#lastAccepted.verifiedRootId, verifiedKid: this.#lastAccepted.verifiedKid };
  }

  get lastAttestation(): RecordValue | null {
    return this.#lastAttestation === null ? null : deepCopy(this.#lastAttestation);
  }
}

// --------------------------------------------------------------------------- //
// Material source, refresh report and refresher
// --------------------------------------------------------------------------- //
export interface PolicyMaterialSource {
  current(): VerifiedPolicySnapshot | null;
  effectiveNow(): Date;
}

export class RuntimePolicyMaterialSource implements PolicyMaterialSource {
  readonly #runtime: { health(): { state: string }; get material(): VerifiedMaterialBundle | null; effectiveNow(): Date };
  #parsedDigest: string | null = null;
  #parsedParts: [RecordValue, RecordValue, PolicyRecoveryCheckpoint, string, string] | null = null;
  #cachedKey: string | null = null;
  #cachedSnapshot: VerifiedPolicySnapshot | null = null;

  constructor(runtime: { health(): { state: string }; get material(): VerifiedMaterialBundle | null; effectiveNow(): Date }) {
    this.#runtime = runtime;
  }

  current(): VerifiedPolicySnapshot | null {
    const health = this.#runtime.health();
    if (health.state !== "READY" && health.state !== "DEGRADED") return null;
    const bundle = this.#runtime.material;
    if (bundle === null) return null;
    const key = [
      bundle.snapshotDigest,
      bundle.attestationId,
      bundle.issuedAt.toISOString(),
      bundle.validUntil.toISOString(),
      String(bundle.maxStaleMs),
    ].join("\u0000");
    if (this.#cachedKey === key && this.#cachedSnapshot !== null) return this.#cachedSnapshot;
    if (this.#parsedDigest !== bundle.snapshotDigest || this.#parsedParts === null) {
      const [head, content, checkpoint] = parseEnvelope(bundle.snapshotBytes);
      const contentDigest = snapshotContentDigest(content).digest as string;
      if (contentDigest !== head.snapshot_digest) {
        throw invalid("envelope content digest differs from head snapshot_digest", "integrity_error");
      }
      this.#parsedParts = [head, content, checkpoint, contentDigest, bundle.snapshotDigest];
      this.#parsedDigest = bundle.snapshotDigest;
    }
    const [head, content, checkpoint, contentDigest, envelopeDigest] = this.#parsedParts;
    const snapshot = new VerifiedPolicySnapshot({
      head,
      content,
      checkpoint,
      envelopeDigest,
      contentDigest,
      attestationId: bundle.attestationId,
      issuedAt: bundle.issuedAt,
      validUntil: bundle.validUntil,
      maxStaleMs: bundle.maxStaleMs,
      effectiveNow: () => this.effectiveNow(),
    });
    this.#cachedKey = key;
    this.#cachedSnapshot = snapshot;
    return snapshot;
  }

  effectiveNow(): Date {
    return this.#runtime.effectiveNow();
  }
}

export interface RefreshReportInit {
  reason: string;
  outcome: string;
  snapshotId: string | null;
  attestationId: string | null;
  issuedAt: Date | null;
  validUntil: Date | null;
  maxStaleMs: number | null;
  policyRevision: number | null;
  policyHeadRevision: number | null;
  trustRevision: number | null;
  identityRevision: number | null;
  identityEpoch: number | null;
  registrationRevision: number | null;
  revocationCursor: string | null;
  generation: number;
  errorCode: string | null;
}

export class RefreshReport {
  readonly reason: string;
  readonly outcome: string;
  readonly snapshotId: string | null;
  readonly attestationId: string | null;
  readonly issuedAt: Date | null;
  readonly validUntil: Date | null;
  readonly maxStaleMs: number | null;
  readonly policyRevision: number | null;
  readonly policyHeadRevision: number | null;
  readonly trustRevision: number | null;
  readonly identityRevision: number | null;
  readonly identityEpoch: number | null;
  readonly registrationRevision: number | null;
  readonly revocationCursor: string | null;
  readonly generation: number;
  readonly errorCode: string | null;

  constructor(init: RefreshReportInit) {
    this.reason = init.reason;
    this.outcome = init.outcome;
    this.snapshotId = init.snapshotId;
    this.attestationId = init.attestationId;
    this.issuedAt = init.issuedAt;
    this.validUntil = init.validUntil;
    this.maxStaleMs = init.maxStaleMs;
    this.policyRevision = init.policyRevision;
    this.policyHeadRevision = init.policyHeadRevision;
    this.trustRevision = init.trustRevision;
    this.identityRevision = init.identityRevision;
    this.identityEpoch = init.identityEpoch;
    this.registrationRevision = init.registrationRevision;
    this.revocationCursor = init.revocationCursor;
    this.generation = init.generation;
    this.errorCode = init.errorCode;
    Object.freeze(this);
  }
}

export class PolicyRefresher {
  readonly #runtime: {
    bootstrap(cancellation?: Cancellation): Promise<unknown>;
    refreshNow(reason?: string): Promise<void>;
    close(graceMs: number, options?: { cancellation?: Cancellation }): Promise<void>;
    health(): { state: string; generation: number };
  };
  readonly #source: RuntimePolicyMaterialSource;
  #closed = false;

  constructor(runtime: {
    bootstrap(cancellation?: Cancellation): Promise<unknown>;
    refreshNow(reason?: string): Promise<void>;
    close(graceMs: number, options?: { cancellation?: Cancellation }): Promise<void>;
    health(): { state: string; generation: number };
    get material(): VerifiedMaterialBundle | null;
    effectiveNow(): Date;
  }, materialSource?: RuntimePolicyMaterialSource) {
    const source = materialSource ?? new RuntimePolicyMaterialSource(runtime);
    if (!(source instanceof RuntimePolicyMaterialSource)) {
      throw invalid("material_source must be RuntimePolicyMaterialSource");
    }
    this.#runtime = runtime;
    this.#source = source;
  }

  get materialSource(): RuntimePolicyMaterialSource {
    return this.#source;
  }

  current(): VerifiedPolicySnapshot | null {
    return this.#source.current();
  }

  async bootstrap(options: { cancellation?: Cancellation } = {}): Promise<RefreshReport> {
    if (this.#closed) throw contractError("runtime_closed", "PolicyRefresher is closed");
    const { cancellation } = options;
    if (cancellation !== undefined && !(cancellation instanceof Cancellation)) {
      throw invalid("cancellation must be Cancellation");
    }
    let errorCode: string | null = null;
    try {
      await this.#runtime.bootstrap(cancellation);
    } catch (error) {
      if (isContractError(error)) errorCode = errorCodeOf(error);
      else throw error;
    }
    return this.#report("bootstrap", errorCode);
  }

  async refreshNow(reason = "manual", options: { cancellation?: Cancellation } = {}): Promise<RefreshReport> {
    if (this.#closed) throw contractError("runtime_closed", "PolicyRefresher is closed");
    if (typeof reason !== "string" || reason.length === 0 || reason.length > 256) {
      throw invalid("reason must be a non-empty bounded string");
    }
    const { cancellation } = options;
    if (cancellation !== undefined && !(cancellation instanceof Cancellation)) {
      throw invalid("cancellation must be Cancellation");
    }
    let errorCode: string | null = null;
    if (cancellation === undefined) {
      try {
        await this.#runtime.refreshNow(reason);
      } catch (error) {
        if (isContractError(error)) errorCode = errorCodeOf(error);
        else throw error;
      }
      return this.#report(reason, errorCode);
    }
    if (cancellation.cancelled) return this.#report(reason, "cancelled");
    const task = this.#runtime.refreshNow(reason);
    task.catch(() => undefined);
    const subscription: { unsubscribe: (() => void) | null } = { unsubscribe: null };
    const cancelled = new Promise<void>((resolve) => {
      subscription.unsubscribe = cancellation.onCancel(() => resolve());
    });
    const winner = await Promise.race([
      task.then(() => "done" as const).catch((error: unknown) => (isContractError(error) ? (error as ContractError) : (() => { throw error; })())),
      cancelled.then(() => "cancelled" as const),
    ]);
    subscription.unsubscribe?.();
    if (winner === "cancelled") return this.#report(reason, "cancelled");
    if (winner !== "done" && isContractError(winner)) errorCode = errorCodeOf(winner);
    return this.#report(reason, errorCode);
  }

  async close(graceMs = 0, options: { cancellation?: Cancellation } = {}): Promise<void> {
    if (this.#closed) return;
    this.#closed = true;
    await this.#runtime.close(graceMs, options);
  }

  #report(reason: string, errorCode: string | null): RefreshReport {
    const health = this.#runtime.health();
    const snapshot = this.current();
    const outcome = errorCode === null && health.state === "READY" ? "PUBLISHED" : health.state;
    return new RefreshReport({
      reason,
      outcome,
      snapshotId: snapshot?.snapshotId ?? null,
      attestationId: snapshot?.attestationId ?? null,
      issuedAt: snapshot?.issuedAt ?? null,
      validUntil: snapshot?.validUntil ?? null,
      maxStaleMs: snapshot?.maxStaleMs ?? null,
      policyRevision: snapshot ? Number(snapshot.checkpoint.policyRevision) : null,
      policyHeadRevision: snapshot ? Number(snapshot.checkpoint.policyHeadRevision) : null,
      trustRevision: snapshot ? Number(snapshot.checkpoint.trustRevision) : null,
      identityRevision: snapshot ? Number(snapshot.checkpoint.identityRevision) : null,
      identityEpoch: snapshot ? Number(snapshot.checkpoint.identityEpoch) : null,
      registrationRevision: snapshot ? Number(snapshot.checkpoint.registrationRevision) : null,
      revocationCursor: snapshot?.checkpoint.revocationCursor ?? null,
      generation: health.generation,
      errorCode,
    });
  }
}

export type { VerifiedMaterialBundleInit };
