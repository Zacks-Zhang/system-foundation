import type { ContractError } from "@foundation/sdk-core";

import { contractError, isRecord, requireDate } from "./errors.js";
import { BootstrapTrustPin } from "../trust/pin.js";
import { sha256Digest } from "../ports/contracts.js";
import { SnapshotWatermark } from "../ports/contracts.js";
import type { PortBinding } from "../ports/contracts.js";
import type { Deadline, Cancellation } from "../ports/contracts.js";
import { toBigInt, isCanonicalCapability } from "../ports/contracts.js";
import type { Numeric } from "../ports/contracts.js";

const ID = /^[a-z][a-z0-9_-]{0,127}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const NONCE = /^[A-Za-z0-9_-]{22,43}$/;

function revision(value: unknown, label: string): Numeric {
  if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0) return value;
  if (typeof value === "bigint" && value >= 0n && value <= (1n << 64n) - 1n) return value;
  throw contractError("invalid_request", `${label} must be an unsigned 64-bit integer`);
}

function canonicalCapabilities(value: unknown, label: string): Set<string> {
  if (!(value instanceof Set) || [...value].some((item) => !isCanonicalCapability(item))) {
    throw contractError("invalid_request", `${label} must be a set of canonical capability ids`);
  }
  return new Set(value as Set<string>);
}

export interface BootstrapRequestInit {
  requestId: string; nonce: string; serviceId: string; workloadId: string; manifestDigest: string; manifestSourceVersion: string;
  contractVersion: string; requiredCapabilities: ReadonlySet<string>; trustDomain: string; rootPin: BootstrapTrustPin;
  minTrustRevision: Numeric; trustEpoch: Numeric; previousWatermark: SnapshotWatermark | null;
}

export class BootstrapRequest {
  readonly requestId: string; readonly nonce: string; readonly serviceId: string; readonly workloadId: string;
  readonly manifestDigest: string; readonly manifestSourceVersion: string; readonly contractVersion: string;
  readonly requiredCapabilities: ReadonlySet<string>; readonly trustDomain: string; readonly rootPin: BootstrapTrustPin;
  readonly minTrustRevision: Numeric; readonly trustEpoch: Numeric; readonly previousWatermark: SnapshotWatermark | null;

  constructor(init: BootstrapRequestInit) {
    for (const [label, value] of [["request_id", init.requestId], ["service_id", init.serviceId], ["workload_id", init.workloadId], ["trust_domain", init.trustDomain]] as const) {
      if (typeof value !== "string" || !ID.test(value)) throw contractError("invalid_request", `${label} must be a canonical id`);
    }
    if (typeof init.nonce !== "string" || !NONCE.test(init.nonce)) throw contractError("invalid_request", "nonce must be canonical unpadded base64url for 16..32 bytes");
    if (typeof init.manifestDigest !== "string" || !DIGEST.test(init.manifestDigest)) throw contractError("invalid_request", "manifest_digest must be a canonical sha256 digest");
    if (typeof init.manifestSourceVersion !== "string" || init.manifestSourceVersion.length < 1 || init.manifestSourceVersion.length > 256) throw contractError("invalid_request", "manifest_source_version must be a bounded non-empty string");
    if (init.contractVersion !== "1.0") throw contractError("invalid_request", "only Contract 1.0 is accepted by this SDK");
    this.requiredCapabilities = canonicalCapabilities(init.requiredCapabilities, "required_capabilities");
    this.minTrustRevision = revision(init.minTrustRevision, "min_trust_revision");
    this.trustEpoch = revision(init.trustEpoch, "trust_epoch");
    if (!(init.rootPin instanceof BootstrapTrustPin)) throw contractError("invalid_request", "root_pin must be a complete BootstrapTrustPin");
    if (init.rootPin.trustDomain !== init.trustDomain) throw contractError("integrity_error", "BootstrapRequest root_pin trust_domain differs from trust_domain");
    if (init.previousWatermark !== null && init.previousWatermark === undefined) throw contractError("invalid_request", "previous_watermark must be SnapshotWatermark or null");
    this.requestId = init.requestId; this.nonce = init.nonce; this.serviceId = init.serviceId; this.workloadId = init.workloadId;
    this.manifestDigest = init.manifestDigest; this.manifestSourceVersion = init.manifestSourceVersion; this.contractVersion = init.contractVersion;
    this.trustDomain = init.trustDomain; this.rootPin = init.rootPin; this.previousWatermark = init.previousWatermark ?? null;
    Object.freeze(this);
  }
}

export interface VerifiedBootstrapInit {
  requestId: string; nonce: string; trustDomain: string; pinnedRootId: string; pinnedRootRevision: Numeric; pinnedRootDigest: string;
  pinnedRootThumbprint: string; verifiedRootId: string; verifiedRootRevision: Numeric; trustRevision: Numeric; trustEpoch: Numeric;
  manifestDigest: string; attestationId: string; issuedAt: Date; validUntil: Date; maxStaleMs: number; capabilities: ReadonlySet<string>;
  watermark: SnapshotWatermark; snapshotBytes: Uint8Array; snapshotDigest: string;
}

export class VerifiedBootstrap {
  readonly requestId: string; readonly nonce: string; readonly trustDomain: string; readonly pinnedRootId: string;
  readonly pinnedRootRevision: Numeric; readonly pinnedRootDigest: string; readonly pinnedRootThumbprint: string;
  readonly verifiedRootId: string; readonly verifiedRootRevision: Numeric; readonly trustRevision: Numeric; readonly trustEpoch: Numeric;
  readonly manifestDigest: string; readonly attestationId: string; readonly issuedAt: Date; readonly validUntil: Date;
  readonly maxStaleMs: number; readonly capabilities: ReadonlySet<string>; readonly watermark: SnapshotWatermark;
  readonly snapshotBytes: Uint8Array; readonly snapshotDigest: string;

  constructor(init: VerifiedBootstrapInit) {
    for (const [label, value] of [["request_id", init.requestId], ["trust_domain", init.trustDomain], ["pinned_root_id", init.pinnedRootId], ["verified_root_id", init.verifiedRootId]] as const) {
      if (typeof value !== "string" || !ID.test(value)) throw contractError("invalid_request", `${label} must be a canonical id`);
    }
    if (typeof init.nonce !== "string" || !NONCE.test(init.nonce)) throw contractError("invalid_request", "nonce must be canonical unpadded base64url for 16..32 bytes");
    for (const [label, value] of [["pinned_root_digest", init.pinnedRootDigest], ["manifest_digest", init.manifestDigest], ["snapshot_digest", init.snapshotDigest]] as const) {
      if (typeof value !== "string" || !DIGEST.test(value)) throw contractError("invalid_request", `${label} must be a canonical sha256 digest`);
    }
    if (typeof init.pinnedRootThumbprint !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(init.pinnedRootThumbprint)) throw contractError("invalid_request", "pinned_root_thumbprint must be a canonical RFC 7638 thumbprint");
    this.pinnedRootRevision = revision(init.pinnedRootRevision, "pinned_root_revision"); this.verifiedRootRevision = revision(init.verifiedRootRevision, "verified_root_revision");
    this.trustRevision = revision(init.trustRevision, "trust_revision"); this.trustEpoch = revision(init.trustEpoch, "trust_epoch");
    if (typeof init.attestationId !== "string" || init.attestationId.length === 0 || init.attestationId.length > 128) throw contractError("invalid_request", "attestation_id must be a bounded non-empty string");
    const issued = requireDate(init.issuedAt, "issued_at"); const valid = requireDate(init.validUntil, "valid_until");
    if (issued.getTime() >= valid.getTime()) throw contractError("integrity_error", "bootstrap validity window is empty");
    if (!Number.isInteger(init.maxStaleMs) || init.maxStaleMs < 0) throw contractError("invalid_request", "max_stale_ms must be a non-negative integer");
    this.capabilities = canonicalCapabilities(init.capabilities, "capabilities");
    if (!(init.watermark instanceof SnapshotWatermark)) throw contractError("invalid_request", "watermark must be SnapshotWatermark");
    if (!(init.snapshotBytes instanceof Uint8Array) || init.snapshotBytes.length === 0) throw contractError("invalid_request", "snapshot_bytes must be non-empty bytes");
    if (sha256Digest(init.snapshotBytes) !== init.snapshotDigest) throw contractError("integrity_error", "snapshot_digest does not match snapshot_bytes");
    if (init.watermark.digest !== init.snapshotDigest) throw contractError("integrity_error", "watermark digest does not match snapshot digest");
    if (toBigInt(init.watermark.trustRevision) !== toBigInt(this.trustRevision)) throw contractError("integrity_error", "watermark trust_revision differs from verified trust revision");
    if (toBigInt(init.watermark.trustEpoch) !== toBigInt(this.trustEpoch)) throw contractError("integrity_error", "watermark trust_epoch differs from verified trust epoch");
    this.requestId = init.requestId; this.nonce = init.nonce; this.trustDomain = init.trustDomain; this.pinnedRootId = init.pinnedRootId;
    this.pinnedRootDigest = init.pinnedRootDigest; this.pinnedRootThumbprint = init.pinnedRootThumbprint; this.verifiedRootId = init.verifiedRootId;
    this.manifestDigest = init.manifestDigest; this.attestationId = init.attestationId; this.issuedAt = issued; this.validUntil = valid;
    this.maxStaleMs = init.maxStaleMs; this.watermark = init.watermark; this.snapshotBytes = init.snapshotBytes; this.snapshotDigest = init.snapshotDigest;
    Object.freeze(this);
  }
}

export interface BootstrapAuthority {
  binding: PortBinding;
  productionBacked: boolean;
  bootstrap(request: BootstrapRequest, options: { deadline: Deadline; cancellation: Cancellation }): Promise<VerifiedBootstrap>;
  refresh(request: BootstrapRequest, options: { deadline: Deadline; cancellation: Cancellation }): Promise<VerifiedBootstrap>;
}

export type { ContractError };
