import { createHash, generateKeyPairSync } from "node:crypto";
import { readFileSync } from "node:fs";

import { canonicalize } from "@foundation/sdk-core";
import {
  BootstrapTrustPin, CoreEndpoint, EndpointPurpose, HttpLimits, HttpStageTimings, HttpResponse,
  KeyMetadata, KeyPurpose, PortBinding, RuntimeLimits, SdkConfig, Signature, SnapshotWatermark,
  VerifiedBootstrap, VerifiedMaterialBundle, publicKeyThumbprint,
} from "../dist/index.js";

const manifestDoc = JSON.parse(readFileSync(new URL("../../../contract/generated/vectors/manifest.json", import.meta.url), "utf8"));
export const MANIFEST = manifestDoc.vectors.find((v) => v.vector_id === "manifest.accept.base").input.value;
export const MANIFEST_BYTES = canonicalize(MANIFEST);
export const REQUIRED_CAPABILITIES = new Set(MANIFEST.required_capabilities);
export const TRUST_DOMAIN = "trust_prod";
export const SERVICE_ID = "docs";
export const WORKLOAD_ID = "wl_docs";
export const STALE_MS = 10_000;

function makePin() {
  const { publicKey } = generateKeyPairSync("ed25519");
  const jwk = publicKey.export({ format: "jwk" });
  const publicJwk = { kty: jwk.kty, crv: jwk.crv, x: jwk.x };
  const mapping = {
    trust_domain: TRUST_DOMAIN, root_id: "root_prod", min_root_revision: "3",
    root_digest: "sha256:" + createHash("sha256").update("root-prod").digest("hex"),
    public_key_jwk: publicJwk, public_key_thumbprint: publicKeyThumbprint(publicJwk),
  };
  return BootstrapTrustPin.fromMapping(mapping);
}

export const ROOT_PIN = makePin();

export class ManualClock {
  constructor() { this.wall = new Date("2026-12-27T08:00:00.000Z"); this.mono = 10_000_000_000n; }
  wallTime() { return new Date(this.wall.getTime()); }
  monotonic() { return this.mono; }
  advance(ms) { this.wall = new Date(this.wall.getTime() + ms); this.mono += BigInt(ms) * 1_000_000n; }
  wallBack(ms) { this.wall = new Date(this.wall.getTime() - ms); }
  monotonicBack(ms) { this.mono -= BigInt(ms) * 1_000_000n; }
}

export class FaultingClock {
  constructor(delegate) { this.delegate = delegate; this.failures = new Map(); }
  fail(method, error) { this.failures.set(method, error); }
  recover() { this.failures.clear(); }
  wallTime() { const e = this.failures.get("wallTime"); if (e) throw e; return this.delegate.wallTime(); }
  monotonic() { const e = this.failures.get("monotonic"); if (e) throw e; return this.delegate.monotonic(); }
}

export class FakeKeyProvider {
  constructor(binding, purposes = new Set([KeyPurpose.CONTEXT_ENVELOPE]), productionBacked = false) {
    this.binding = binding; this.purposes = purposes; this.productionBacked = productionBacked; this.calls = 0;
  }
  async sign(keyRef, payload, purpose) {
    this.calls += 1;
    return new Signature(keyRef, purpose, "EdDSA", new Uint8Array(64).fill(120));
  }
  async publicMetadata(keyRef) {
    return new KeyMetadata(keyRef, ROOT_PIN.publicKeyJwk, ROOT_PIN.publicKeyThumbprint, this.purposes);
  }
}

export class FakeSnapshotStore {
  constructor(binding, { productionBacked = false, persistent = false, atomicCompareAndSave = false } = {}) {
    this.binding = binding; this.productionBacked = productionBacked; this.persistent = persistent; this.atomicCompareAndSave = atomicCompareAndSave;
    this.bundle = null; this.loadError = null; this.saveError = null; this.returnWatermark = null; this.saves = 0;
  }
  async load() { if (this.loadError) throw this.loadError; return this.bundle; }
  async compareAndSave(expected, bundle) {
    if (this.saveError) throw this.saveError;
    const current = this.bundle === null ? null : this.bundle.watermark;
    if (expected !== current) throw new Error("expected watermark mismatch");
    this.bundle = bundle; this.saves += 1; return this.returnWatermark ?? bundle.watermark;
  }
}

export class FakeReplayStore {
  constructor(binding, { productionBacked = false, persistentCrossInstance = false, atomic = false } = {}) {
    this.binding = binding; this.productionBacked = productionBacked; this.persistentCrossInstance = persistentCrossInstance; this.atomic = atomic; this.disposition = "new";
  }
  async consume() { return this.disposition; }
}

export class FakeHttpTransport {
  constructor(binding, purposes = new Set(Object.values(EndpointPurpose)), productionBacked = false) {
    this.binding = binding; this.purposes = purposes; this.productionBacked = productionBacked;
  }
  async send() { return new HttpResponse(200, [], new Uint8Array([123, 125]), new HttpStageTimings(0, 1, 1, 1, 3)); }
}

export class FakeAuthority {
  constructor({ clock, binding, pin = ROOT_PIN, productionBacked = false }) {
    this.clock = clock; this.binding = binding; this.pin = pin; this.productionBacked = productionBacked;
    this.bootstrapOutcomes = []; this.refreshOutcomes = []; this.bootstrapCalls = []; this.refreshCalls = [];
    this.bootstrapGate = null; this.refreshGate = null; this._counter = 0;
  }

  makeVerified(request, increment = true) {
    if (increment) this._counter += 1;
    const number = this._counter;
    const snapshot = new TextEncoder().encode("verified-snapshot-" + number);
    const digest = "sha256:" + createHash("sha256").update(snapshot).digest("hex");
    const trustRevision = Math.max(Number(request.minTrustRevision), 10 + number);
    const watermark = new SnapshotWatermark({
      policyRevision: 10 + number, policyHeadRevision: 10 + number, identityRevision: 10 + number,
      identityEpoch: 1, trustRevision, trustEpoch: Number(request.trustEpoch), registrationRevision: 10 + number,
      revocationOrdinal: 10 + number, digest,
    });
    return new VerifiedBootstrap({
      requestId: request.requestId, nonce: request.nonce, trustDomain: request.trustDomain,
      pinnedRootId: this.pin.rootId, pinnedRootRevision: Math.max(Number(this.pin.minRootRevision), 3),
      pinnedRootDigest: this.pin.rootDigest, pinnedRootThumbprint: this.pin.publicKeyThumbprint,
      verifiedRootId: this.pin.rootId, verifiedRootRevision: Math.max(Number(this.pin.minRootRevision), 3),
      trustRevision, trustEpoch: Number(request.trustEpoch), manifestDigest: request.manifestDigest,
      attestationId: "att_" + number,
      issuedAt: new Date(this.clock.wall.getTime() - 1000 + number), validUntil: new Date(this.clock.wall.getTime() + 60000),
      maxStaleMs: STALE_MS, capabilities: request.requiredCapabilities, watermark, snapshotBytes: snapshot, snapshotDigest: digest,
    });
  }

  async bootstrap(request) { this.bootstrapCalls.push(request); if (this.bootstrapGate) await this.bootstrapGate; const outcome = this.bootstrapOutcomes.shift(); if (outcome !== undefined) return this._resolve(outcome); return this.makeVerified(request); }
  async refresh(request) { this.refreshCalls.push(request); if (this.refreshGate) await this.refreshGate; const outcome = this.refreshOutcomes.shift(); if (outcome !== undefined) return this._resolve(outcome); return this.makeVerified(request); }
  async _resolve(outcome) {
    if (typeof outcome === "function") outcome = outcome();
    if (outcome && typeof outcome.then === "function") outcome = await outcome;
    if (outcome instanceof Error) throw outcome;
    return outcome;
  }
}

export function makeHarness({
  production = false,
  refreshIntervalMs = 60_000,
  maxBootstrapAttempts = 2,
  bootstrapTimeoutMs = 1_000,
  maxInFlight = 2,
  maxWaiters = 4,
} = {}) {
  const clock = new ManualClock();
  const pin = ROOT_PIN;
  const binding = new PortBinding(TRUST_DOMAIN, SERVICE_ID, WORKLOAD_ID);
  const keyProvider = new FakeKeyProvider(binding, new Set([KeyPurpose.CONTEXT_ENVELOPE]), production);
  const snapshotStore = new FakeSnapshotStore(binding, { productionBacked: production, persistent: production, atomicCompareAndSave: production });
  const replayStore = new FakeReplayStore(binding, { productionBacked: production, persistentCrossInstance: production, atomic: production });
  const httpTransport = new FakeHttpTransport(binding, new Set(Object.values(EndpointPurpose)), production);
  const authority = new FakeAuthority({ clock, binding, pin, productionBacked: production });
  const init = {
    serviceId: SERVICE_ID, workloadId: WORKLOAD_ID, manifestBytes: MANIFEST_BYTES,
    manifestSourceVersion: MANIFEST.manifest_revision,
    coreEndpoints: [
      new CoreEndpoint(EndpointPurpose.BOOTSTRAP, "https://core.example.test/bootstrap"),
      new CoreEndpoint(EndpointPurpose.ATTESTATION, "https://core.example.test/attest"),
      new CoreEndpoint(EndpointPurpose.SNAPSHOT, "https://core.example.test/snapshot"),
    ],
    requiredCapabilities: REQUIRED_CAPABILITIES,
    requiredKeyPurposes: new Set([KeyPurpose.CONTEXT_ENVELOPE]), trustDomain: TRUST_DOMAIN, rootPin: pin,
    minTrustRevision: 1, trustEpoch: 4, clock, keyProvider, snapshotStore, replayStore, httpTransport,
    bootstrapAuthority: authority, httpLimits: new HttpLimits(50, 100, 100, 100, 300, 1_000_000, 1_000_000),
    limits: new RuntimeLimits({ bootstrapTimeoutMs, refreshTimeoutMs: 1_000, refreshIntervalMs, maxBootstrapAttempts, retryBackoffMs: 1, maxManifestBytes: 1_000_000, maxInFlight, maxWaiters }),
  };
  const config = production ? new SdkConfig(init) : SdkConfig.forTestsOnly(init);
  return { clock, pin, binding, keyProvider, snapshotStore, replayStore, httpTransport, authority, config };
}

export function cloneWatermark(wm, overrides = {}) {
  return new SnapshotWatermark({
    policyRevision: wm.policyRevision, policyHeadRevision: wm.policyHeadRevision, identityRevision: wm.identityRevision,
    identityEpoch: wm.identityEpoch, trustRevision: wm.trustRevision, trustEpoch: wm.trustEpoch,
    registrationRevision: wm.registrationRevision, revocationOrdinal: wm.revocationOrdinal, digest: wm.digest,
    ...overrides,
  });
}
