import { randomBytes } from "node:crypto";
import { ContractError } from "@foundation/sdk-core";

import { contractError, errorCodeOf, errorName, isContractError } from "./errors.js";
import { isClockFailure, makeClockFailure, AnchoredClock, type ReceivedAnchor } from "./clock.js";
import { BootstrapRequest, VerifiedBootstrap } from "./core.js";
import { SdkConfig } from "./config.js";
import { CapabilitySet, HealthSnapshot, RuntimeState, requireTransition } from "./state.js";
import { Cancellation, Deadline, SnapshotWatermark, VerifiedMaterialBundle, PortBinding, ensureWatermarkNotLower, toBigInt } from "../ports/contracts.js";

const TRANSIENT_CODES = new Set(["timeout", "unavailable", "snapshot_stale", "cancelled"]);
const DEGRADABLE_REFRESH_CODES = new Set(["timeout", "unavailable", "snapshot_stale", "cancelled", "limit_exceeded"]);
const SDK_SUPPORTED_CAPABILITIES = new Set(["urn:omni:capability:foundation:approval.grant"]);
const CONTRACT_SUPPORTED_CAPABILITIES = new Set(["urn:omni:capability:foundation:approval.grant"]);
const FORCE_CLOSE_TIMEOUT_MS = 250;

export class RuntimeBootstrapError extends ContractError {
  readonly health: HealthSnapshot;
  constructor(error: ContractError, health: HealthSnapshot) {
    super(error.error_code, error.message);
    this.name = "RuntimeBootstrapError";
    this.health = health;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

class CandidateRejected extends ContractError {
  constructor(code: string, message: string) { super(code as never, message); this.name = "CandidateRejected"; }
}

interface SlotWaiter { grant(): boolean; }

function closedError(): ContractError { return contractError("runtime_closed", "Runtime is closed and must be replaced with a new instance"); }
function watermarkEqual(a: SnapshotWatermark, b: SnapshotWatermark): boolean {
  const x = a.orderedValues(); const y = b.orderedValues();
  return x.every((value, index) => value === y[index]) && a.digest === b.digest;
}
function isSetSubset(required: ReadonlySet<string>, admitted: ReadonlySet<string>): boolean {
  for (const item of required) if (!admitted.has(item)) return false;
  return true;
}
function intersect(...sets: ReadonlySet<string>[]): Set<string> {
  const out = new Set<string>();
  for (const item of sets[0] ?? []) if (sets.every((s) => s.has(item))) out.add(item);
  return out;
}

export class Runtime {
  readonly config: SdkConfig;
  private readonly _anchoredClock: AnchoredClock;
  private _state: RuntimeState = RuntimeState.EMPTY;
  private _generation = 0;
  private _closed = false;
  private _reasonCode = "empty";
  private _reasonMessage = "Runtime has not been bootstrapped";
  private _material: VerifiedMaterialBundle | null = null;
  private _materialAnchor: ReceivedAnchor | null = null;
  private _capabilities: CapabilitySet = CapabilitySet.empty();
  private _lastAttestationId: string | null = null;
  private _lastIssuedAt: Date | null = null;
  private _lastRefreshReason: string | null = null;
  private _tasks = new Set<Promise<unknown>>();
  private _cancellations = new Set<Cancellation>();
  private _bootstrapTask: Promise<Runtime> | null = null;
  private _bootstrapCancellation: Cancellation | null = null;
  private _refreshTask: Promise<void> | null = null;
  private _refreshLoopTask: Promise<void> | null = null;
  private _closeTask: Promise<void> | null = null;
  private _activeSequences = 0;
  private _slotWaiters: SlotWaiter[] = [];
  private get _waiters(): number { return this._slotWaiters.length; }

  constructor(config: SdkConfig) {
    if (!(config instanceof SdkConfig)) throw contractError("invalid_configuration", "Runtime requires an SdkConfig");
    this.config = config;
    this._anchoredClock = new AnchoredClock(config.clock);
  }

  get state(): RuntimeState { return this.health().state; }

  health(): HealthSnapshot {
    if (this._state === RuntimeState.READY || this._state === RuntimeState.DEGRADED) {
      const material = this._material; const anchor = this._materialAnchor;
      if (material === null || anchor === null) {
        this._settleFailureLocked(contractError("anchor_missing", "Published material has no process-local anchor"), {
          expectedGeneration: this._generation, phase: "health",
        });
      } else {
        try {
          this._anchoredClock.ensureFresh(anchor, { issuedAt: material.issuedAt, validUntil: material.validUntil, maxStaleMs: material.maxStaleMs });
        } catch (error) {
          if (isContractError(error)) this._settleFailureLocked(error, { expectedGeneration: this._generation, phase: "health" });
          else throw error;
        }
      }
    }
    return this._healthLocked();
  }

  capabilities(): CapabilitySet { return this.health().capabilities; }

  /** Current immutable verified material view, or null (no I/O). */
  get material(): VerifiedMaterialBundle | null { return this._material; }

  /** Anchored effective time of the current process-local material. */
  effectiveNow(): Date {
    if (this._closed) throw closedError();
    const anchor = this._materialAnchor;
    if (anchor === null) throw contractError("anchor_missing", "Runtime has no current process-local material anchor");
    return this._anchoredClock.effectiveNow(anchor);
  }

  async bootstrap(cancellation?: Cancellation): Promise<Runtime> {
    if (cancellation !== undefined && !(cancellation instanceof Cancellation)) throw contractError("invalid_request", "cancellation must be Cancellation");
    if (this._closed) throw closedError();
    let task: Promise<Runtime>;
    if (this._bootstrapTask !== null) task = this._bootstrapTask;
    else {
      if (![RuntimeState.EMPTY, RuntimeState.STALE, RuntimeState.BLOCKED].includes(this._state)) {
        throw contractError("invalid_transition", `bootstrap is not allowed from ${this._state}`);
      }
      this._generation += 1;
      requireTransition(this._state, RuntimeState.BOOTSTRAPPING);
      this._state = RuntimeState.BOOTSTRAPPING;
      this._reasonCode = "bootstrapping";
      this._reasonMessage = "Validating configuration and retrieving online bootstrap proof";
      this._material = null; this._materialAnchor = null; this._capabilities = CapabilitySet.empty();
      const workerCancel = new Cancellation();
      this._bootstrapCancellation = workerCancel;
      task = this._bootstrapWorker(workerCancel, this._generation);
      this._bootstrapTask = task; this._tasks.add(task);
    }
    let off: (() => void) | null = null;
    if (cancellation !== undefined) {
      if (cancellation.cancelled) { this._bootstrapCancellation?.cancel("operation-cancelled"); }
      off = cancellation.onCancel(() => { this._bootstrapCancellation?.cancel("operation-cancelled"); });
    }
    try { return await task; }
    finally { off?.(); }
  }

  async refreshNow(reason?: string): Promise<void> {
    if (reason !== undefined && (typeof reason !== "string" || reason.length === 0 || reason.length > 256)) {
      throw contractError("invalid_request", "refresh reason must be a bounded non-empty string");
    }
    if (reason !== undefined) this._lastRefreshReason = reason;
    const task = this._ensureRefreshTask(true);
    await task;
  }

  async close(graceMs: number, options?: { cancellation?: Cancellation }): Promise<void> {
    if (typeof graceMs !== "number" || !Number.isInteger(graceMs) || graceMs < 0) throw contractError("invalid_request", "close grace must be non-negative integer milliseconds");
    if (options?.cancellation !== undefined && !(options.cancellation instanceof Cancellation)) throw contractError("invalid_request", "cancellation must be Cancellation");
    if (this._closeTask !== null) {
      try { await this._closeTask; return; } catch (error) {
        if (!(isContractError(error) && errorCodeOf(error) === "close_timeout")) throw error;
        this._closeTask = null;
      }
    }
    if (this._closed && this._state === RuntimeState.EMPTY && this._reasonCode === "closed" && this._tasks.size === 0) return;
    if (!this._closed) {
      this._closed = true; this._generation += 1;
      requireTransition(this._state, RuntimeState.EMPTY);
      this._state = RuntimeState.EMPTY;
    }
    this._reasonCode = "closing"; this._reasonMessage = "Runtime is cancelling scoped work";
    this._material = null; this._materialAnchor = null; this._capabilities = CapabilitySet.empty(); this._anchoredClock.clear();
    for (const token of [...this._cancellations]) token.cancel("runtime-close");
    const task = this._finishClose(graceMs, options?.cancellation ?? null);
    this._closeTask = task;
    await task;
  }

  private _healthLocked(): HealthSnapshot {
    return new HealthSnapshot(this._state, this._state === RuntimeState.READY, true, this._generation, this._reasonCode, this._reasonMessage, this._capabilities);
  }

  private _transitionLocked(target: RuntimeState, reasonCode: string, reasonMessage: string, capabilities: CapabilitySet): number {
    if (this._state !== target) requireTransition(this._state, target);
    this._state = target; this._generation += 1; this._reasonCode = reasonCode; this._reasonMessage = reasonMessage;
    if ([RuntimeState.STALE, RuntimeState.BLOCKED, RuntimeState.EMPTY].includes(target)) capabilities = CapabilitySet.empty();
    this._capabilities = capabilities;
    if ([RuntimeState.STALE, RuntimeState.BLOCKED, RuntimeState.EMPTY].includes(target)) {
      if (this._materialAnchor !== null) this._anchoredClock.discard(this._materialAnchor);
      this._materialAnchor = null;
    }
    return this._generation;
  }

  private _settleFailureLocked(error: ContractError, options: { expectedGeneration: number; phase: "bootstrap" | "refresh" | "health"; candidateIsolated?: boolean; persistedCandidate?: boolean }): number | null {
    const { expectedGeneration, phase, candidateIsolated = false, persistedCandidate = false } = options;
    if (this._closed || this._generation !== expectedGeneration) return null;
    let target: RuntimeState; let reason = error;
    if (phase === "bootstrap") {
      if (this._state !== RuntimeState.BOOTSTRAPPING) return null;
      target = TRANSIENT_CODES.has(errorCodeOf(error)) ? RuntimeState.STALE : RuntimeState.BLOCKED;
    } else if (phase === "refresh") {
      if (this._state !== RuntimeState.READY && this._state !== RuntimeState.DEGRADED) return null;
      target = RuntimeState.BLOCKED;
      if (persistedCandidate) {
        target = TRANSIENT_CODES.has(errorCodeOf(error)) ? RuntimeState.STALE : RuntimeState.BLOCKED;
      } else if (isClockFailure(error)) {
        target = RuntimeState.STALE;
      } else if (candidateIsolated || DEGRADABLE_REFRESH_CODES.has(errorCodeOf(error))) {
        const material = this._material; const anchor = this._materialAnchor;
        if (material === null || anchor === null) {
          target = RuntimeState.BLOCKED; reason = contractError("anchor_missing", "refresh failed without a current process-local anchor");
        } else {
          try { this._anchoredClock.ensureFresh(anchor, { issuedAt: material.issuedAt, validUntil: material.validUntil, maxStaleMs: material.maxStaleMs }); target = RuntimeState.DEGRADED; }
          catch (currentError) {
            if (isContractError(currentError)) { target = ["clock_regression", "anchor_missing"].includes(errorCodeOf(currentError)) ? RuntimeState.BLOCKED : RuntimeState.STALE; reason = currentError; }
            else throw currentError;
          }
        }
      }
    } else {
      if (this._state !== RuntimeState.READY && this._state !== RuntimeState.DEGRADED) return null;
      target = ["clock_regression", "anchor_missing"].includes(errorCodeOf(error)) ? RuntimeState.BLOCKED : RuntimeState.STALE;
    }
    const capabilities = target === RuntimeState.DEGRADED ? this._capabilities : CapabilitySet.empty();
    const generation = this._transitionLocked(target, errorCodeOf(reason), reason.message, capabilities);
    if (persistedCandidate && target === RuntimeState.STALE) this._material = null;
    return generation;
  }

  private _publishReadyLocked(options: { expectedGeneration: number; bundle: VerifiedMaterialBundle; anchor: ReceivedAnchor; reasonCode: string; reasonMessage: string }): number {
    const { expectedGeneration, bundle, anchor, reasonCode, reasonMessage } = options;
    if (this._closed) { this._anchoredClock.discard(anchor); throw closedError(); }
    if (this._generation !== expectedGeneration) { this._anchoredClock.discard(anchor); throw contractError("superseded_refresh", "an older runtime generation cannot publish material"); }
    if (this._state !== RuntimeState.READY) requireTransition(this._state, RuntimeState.READY);
    this._state = RuntimeState.READY; this._generation += 1; this._reasonCode = reasonCode; this._reasonMessage = reasonMessage;
    const oldAnchor = this._materialAnchor;
    this._material = bundle; this._materialAnchor = anchor; this._capabilities = new CapabilitySet(bundle.capabilities);
    if (oldAnchor !== null) this._anchoredClock.discard(oldAnchor);
    return this._generation;
  }

  private _request(previous: SnapshotWatermark | null): BootstrapRequest {
    return new BootstrapRequest({
      requestId: "req_" + randomBytes(16).toString("hex"), nonce: randomBytes(24).toString("base64url"),
      serviceId: this.config.serviceId, workloadId: this.config.workloadId, manifestDigest: this.config.manifestDigest,
      manifestSourceVersion: this.config.manifestSourceVersion, contractVersion: "1.0",
      requiredCapabilities: this.config.requiredCapabilities, trustDomain: this.config.trustDomain,
      rootPin: this.config.rootPin, minTrustRevision: this.config.minTrustRevision, trustEpoch: this.config.trustEpoch,
      previousWatermark: previous,
    });
  }

  private async _bootstrapWorker(cancellation: Cancellation, expectedGeneration: number): Promise<Runtime> {
    this._cancellations.add(cancellation);
    let persisted: VerifiedMaterialBundle | null = null;
    try {
      await this._acquireSlot(cancellation);
      try {
        persisted = await this._loadPersisted(cancellation);
        let expectedWatermark: SnapshotWatermark | null = persisted === null ? null : persisted.watermark;
        let lastError: ContractError | null = null;
        for (let attempt = 0; attempt < this.config.limits.maxBootstrapAttempts; attempt += 1) {
          cancellation.throwIfCancelled();
          const request = this._request(expectedWatermark);
          let anchor: ReceivedAnchor | null = null;
          try {
            const evidence = await this._runPort((deadline, token) => this.config.bootstrapAuthority.bootstrap(request, { deadline, cancellation: token }), this.config.limits.bootstrapTimeoutMs, "BootstrapAuthority", cancellation);
            const validated = this._validateVerified(evidence, request, persisted, false);
            anchor = validated[1];
            try {
              const stored = await this._saveBundle(expectedWatermark, validated[0], cancellation);
              if (stored !== null && !watermarkEqual(stored, validated[0].watermark)) throw contractError("persistent_state_conflict", "SnapshotStore returned a watermark other than the compare-and-save candidate");
              persisted = validated[0]; expectedWatermark = stored;
              if (this._closed) throw closedError();
              if (this._generation !== expectedGeneration) throw contractError("superseded_refresh", "bootstrap result was superseded before publication");
              this._anchoredClock.ensureFresh(anchor, { issuedAt: validated[0].issuedAt, validUntil: validated[0].validUntil, maxStaleMs: validated[0].maxStaleMs });
              this._publishReadyLocked({ expectedGeneration, bundle: validated[0], anchor, reasonCode: "online_bootstrap_ready", reasonMessage: "Online root pin, trust, manifest, and attestation were verified" });
              this._lastAttestationId = validated[0].attestationId; this._lastIssuedAt = validated[0].issuedAt;
              this._ensureRefreshLoop();
              return this;
            } catch (error) { this._anchoredClock.discard(anchor); throw error; }
          } catch (error) {
            const contract = isContractError(error) ? error : this._normalizePortException("bootstrap", error);
            if (errorCodeOf(contract) === "cancelled" || errorCodeOf(contract) === "runtime_closed") throw contract;
            lastError = contract;
            if (!TRANSIENT_CODES.has(errorCodeOf(contract))) throw contract;
            if (attempt + 1 >= this.config.limits.maxBootstrapAttempts) throw contract;
            const delayMs = Math.min(this.config.limits.retryBackoffMs * (2 ** attempt), 60_000);
            await this._sleep(delayMs, cancellation);
          }
        }
        throw lastError ?? contractError("unavailable", "bootstrap failed without an error");
      } finally { this._releaseSlot(); }
    } catch (error) {
      if (isContractError(error) && (errorCodeOf(error) === "runtime_closed" || errorCodeOf(error) === "superseded_refresh")) throw error;
      const contract = isContractError(error) ? error : this._normalizePortException("bootstrap", error);
      this._settleFailureLocked(contract, { expectedGeneration, phase: "bootstrap" });
      throw new RuntimeBootstrapError(contract, this.health());
    } finally {
      this._cancellations.delete(cancellation);
      if (this._bootstrapCancellation === cancellation) this._bootstrapCancellation = null;
      const completedBootstrap = this._bootstrapTask;
      this._bootstrapTask = null;
      if (completedBootstrap !== null) this._tasks.delete(completedBootstrap);
    }
  }

  private async _loadPersisted(cancellation: Cancellation): Promise<VerifiedMaterialBundle | null> {
    let stored: unknown;
    try { stored = await this._runPort((deadline, token) => this.config.snapshotStore.load({ deadline, cancellation: token }), this.config.limits.bootstrapTimeoutMs, "SnapshotStore", cancellation); }
    catch (error) {
      if (isContractError(error) && ["timeout", "unavailable", "cancelled", "runtime_closed", "clock_regression", "close_timeout"].includes(errorCodeOf(error))) throw error;
      throw contractError("persistent_state_conflict", "SnapshotStore load failed closed: " + (isContractError(error) ? error.message : String(error)));
    }
    cancellation.throwIfCancelled();
    if (stored === null) return null;
    if (!(stored instanceof VerifiedMaterialBundle)) throw contractError("persistent_state_conflict", "SnapshotStore returned an unverified snapshot type");
    if (!new PortBinding(stored.trustDomain, stored.serviceId, stored.workloadId).equals(this.config.binding())) throw contractError("persistent_state_conflict", "persisted snapshot binding differs from configuration");
    return stored;
  }

  private async _saveBundle(expected: SnapshotWatermark | null, bundle: VerifiedMaterialBundle, cancellation: Cancellation): Promise<SnapshotWatermark> {
    ensureWatermarkNotLower(expected, bundle.watermark);
    let stored: unknown;
    try { stored = await this._runPort((deadline, token) => this.config.snapshotStore.compareAndSave(expected, bundle, { deadline, cancellation: token }), this.config.limits.bootstrapTimeoutMs, "SnapshotStore", cancellation); }
    catch (error) {
      if (isContractError(error) && ["timeout", "unavailable", "cancelled", "runtime_closed", "clock_regression", "close_timeout"].includes(errorCodeOf(error))) throw error;
      throw contractError("persistent_state_conflict", "SnapshotStore rejected compare-and-save: " + (isContractError(error) ? error.message : String(error)));
    }
    cancellation.throwIfCancelled();
    if (!(stored instanceof SnapshotWatermark)) throw contractError("persistent_state_conflict", "SnapshotStore returned an invalid watermark");
    try { ensureWatermarkNotLower(expected, stored); }
    catch (error) { throw contractError("persistent_state_conflict", "SnapshotStore returned a regressing or conflicting watermark: " + (isContractError(error) ? error.message : String(error))); }
    return stored;
  }

  private _validateVerified(evidence: VerifiedBootstrap, request: BootstrapRequest, previous: VerifiedMaterialBundle | null, active: boolean): [VerifiedMaterialBundle, ReceivedAnchor] {
    const anchor = this._anchoredClock.capture();
    try { return [this._validateVerifiedMaterial(evidence, request, previous, active, anchor), anchor]; }
    catch (error) { this._anchoredClock.discard(anchor); throw error; }
  }

  private _validateVerifiedMaterial(evidence: VerifiedBootstrap, request: BootstrapRequest, previous: VerifiedMaterialBundle | null, active: boolean, anchor: ReceivedAnchor): VerifiedMaterialBundle {
    if (active) {
      if (previous === null) throw contractError("anchor_missing", "refresh has no previous material");
      if (this._materialAnchor === null) throw contractError("anchor_missing", "refresh has no current monotonic anchor");
      this._anchoredClock.effectiveNow(this._materialAnchor);
    }
    if (!(evidence instanceof VerifiedBootstrap)) throw contractError("integrity_error", "bootstrap authority returned an invalid proof type");
    if (evidence.requestId !== request.requestId || evidence.nonce !== request.nonce) throw contractError("integrity_error", "bootstrap proof does not echo the fresh request binding");
    if (evidence.trustDomain !== this.config.trustDomain) throw contractError("unauthenticated", "bootstrap proof trust_domain differs from configuration");
    const pin = this.config.rootPin;
    if (evidence.pinnedRootId !== pin.rootId || evidence.pinnedRootDigest !== pin.rootDigest || evidence.pinnedRootThumbprint !== pin.publicKeyThumbprint) throw contractError("unauthenticated", "bootstrap proof does not bind the configured root pin");
    if (toBigInt(evidence.pinnedRootRevision) < BigInt(pin.minRootRevision)) throw contractError("revision_conflict", "pinned root revision is below the configured minimum");
    if (evidence.verifiedRootId === evidence.pinnedRootId && toBigInt(evidence.verifiedRootRevision) < toBigInt(evidence.pinnedRootRevision)) throw contractError("revision_conflict", "verified root revision regressed");
    if (toBigInt(evidence.trustEpoch) !== toBigInt(this.config.trustEpoch)) throw contractError("revision_conflict", "trust_epoch differs from configuration");
    if (toBigInt(evidence.trustRevision) < toBigInt(this.config.minTrustRevision)) throw contractError("revision_conflict", "trust_revision is below min_trust_revision");
    if (evidence.manifestDigest !== this.config.manifestDigest) throw contractError("integrity_error", "bootstrap proof manifest digest differs from config bytes");
    for (const cap of this.config.requiredCapabilities) if (!SDK_SUPPORTED_CAPABILITIES.has(cap) || !CONTRACT_SUPPORTED_CAPABILITIES.has(cap)) throw contractError("capability_unavailable", "SDK or Contract 1.0 does not implement a configured required capability");
    for (const cap of this.config.requiredCapabilities) if (!evidence.capabilities.has(cap)) throw contractError("capability_unavailable", "bootstrap proof omits a required capability");
    const admitted = intersect(evidence.capabilities, this.config.requiredCapabilities, this.config.manifestCapabilities, SDK_SUPPORTED_CAPABILITIES, CONTRACT_SUPPORTED_CAPABILITIES);
    if (!isSetSubset(this.config.requiredCapabilities, admitted)) throw contractError("capability_unavailable", "configured required capabilities are not all allowed by the accepted Manifest");
    if (previous !== null && (evidence.attestationId === previous.attestationId || evidence.issuedAt.getTime() <= previous.issuedAt.getTime())) throw contractError("integrity_error", "bootstrap/refresh reused a persisted or in-flight attestation identity or timestamp");
    if (this._lastAttestationId !== null && (evidence.attestationId === this._lastAttestationId || this._lastIssuedAt === null || evidence.issuedAt.getTime() <= this._lastIssuedAt.getTime())) throw contractError("integrity_error", "refresh reused an attestation id or did not advance issued_at");
    const previousWatermark = previous === null ? null : previous.watermark;
    try { ensureWatermarkNotLower(previousWatermark, evidence.watermark); }
    catch (error) { if (active && isContractError(error) && errorCodeOf(error) === "revision_conflict") throw new CandidateRejected(errorCodeOf(error), error.message); throw error; }
    this._anchoredClock.ensureFresh(anchor, { issuedAt: evidence.issuedAt, validUntil: evidence.validUntil, maxStaleMs: evidence.maxStaleMs });
    return new VerifiedMaterialBundle({
      snapshotBytes: evidence.snapshotBytes, snapshotDigest: evidence.snapshotDigest, watermark: evidence.watermark,
      trustDomain: evidence.trustDomain, serviceId: this.config.serviceId, workloadId: this.config.workloadId,
      attestationId: evidence.attestationId, issuedAt: evidence.issuedAt, validUntil: evidence.validUntil,
      maxStaleMs: evidence.maxStaleMs, capabilities: admitted,
    });
  }

  private _ensureRefreshTask(requireActive: boolean): Promise<void> {
    if (this._closed) throw closedError();
    if (requireActive && this._state !== RuntimeState.READY && this._state !== RuntimeState.DEGRADED) throw contractError("invalid_transition", `refresh is not allowed from ${this._state}`);
    if (this._refreshTask !== null) return this._refreshTask;
    const cancellation = new Cancellation();
    const task = this._refreshCycle(cancellation);
    this._refreshTask = task; this._cancellations.add(cancellation); this._tasks.add(task);
    return task;
  }

  private async _refreshCycle(cancellation: Cancellation): Promise<void> {
    const expectedGeneration = this._generation;
    const current = this._material;
    if (this._state !== RuntimeState.READY && this._state !== RuntimeState.DEGRADED) throw contractError("invalid_transition", "refresh left READY/DEGRADED before start");
    if (current === null) throw contractError("anchor_missing", "refresh has no current material");
    const request = this._request(current.watermark);
    let persistedCandidate = false;
    try {
      await this._acquireSlot(cancellation);
      try {
        const evidence = await this._runPort((deadline, token) => this.config.bootstrapAuthority.refresh(request, { deadline, cancellation: token }), this.config.limits.refreshTimeoutMs, "BootstrapAuthority", cancellation);
        const validated = this._validateVerified(evidence, request, current, true);
        const anchor = validated[1];
        try {
          const stored = await this._saveBundle(current.watermark, validated[0], cancellation);
          if (!watermarkEqual(stored, validated[0].watermark)) throw contractError("persistent_state_conflict", "SnapshotStore returned a watermark other than the refresh candidate");
          persistedCandidate = true;
          if (this._closed) throw closedError();
          if (this._generation !== expectedGeneration) throw contractError("superseded_refresh", "refresh result was superseded before publication");
          this._anchoredClock.ensureFresh(anchor, { issuedAt: validated[0].issuedAt, validUntil: validated[0].validUntil, maxStaleMs: validated[0].maxStaleMs });
          this._publishReadyLocked({ expectedGeneration, bundle: validated[0], anchor, reasonCode: "online_refresh_ready", reasonMessage: "Online refresh published a newly attested immutable snapshot" });
          this._lastAttestationId = validated[0].attestationId; this._lastIssuedAt = validated[0].issuedAt;
          return;
        } catch (error) { this._anchoredClock.discard(anchor); throw error; }
      } finally { this._releaseSlot(); }
    } catch (error) {
      const contract = isContractError(error) ? error : this._normalizePortException("refresh", error);
      if (errorCodeOf(contract) === "cancelled" && this._closed) return;
      if (this._closed) throw closedError();
      if (this._generation !== expectedGeneration) throw contractError("superseded_refresh", "expired refresh generation was rejected");
      this._settleFailureLocked(contract, { expectedGeneration, phase: "refresh", candidateIsolated: contract instanceof CandidateRejected, persistedCandidate });
      throw contract;
    } finally {
      this._cancellations.delete(cancellation);
      const completedRefresh = this._refreshTask;
      this._refreshTask = null;
      if (completedRefresh !== null) this._tasks.delete(completedRefresh);
    }
  }

  private _ensureRefreshLoop(): void {
    if (this._closed || this._refreshLoopTask !== null) return;
    const task = this._refreshLoop();
    this._refreshLoopTask = task; this._tasks.add(task);
  }

  private async _refreshLoop(): Promise<void> {
    const loopCancel = new Cancellation(); this._cancellations.add(loopCancel);
    try {
      while (true) {
        const health = this.health();
        if (health.state !== RuntimeState.READY && health.state !== RuntimeState.DEGRADED) return;
        const material = this._material; const anchor = this._materialAnchor;
        if (material === null || anchor === null) return;
        try {
          const [effectiveNow, ageMs] = this._anchoredClock.effectiveNowAndAgeMs(anchor, material.issuedAt);
          const remainingAgeNs = BigInt(Math.max(0, material.maxStaleMs - ageMs)) * 1_000_000n;
          const remainingValidNs = (BigInt(material.validUntil.getTime()) - BigInt(effectiveNow.getTime())) * 1_000_000n;
          const remainingMs = Number((remainingAgeNs < remainingValidNs ? remainingAgeNs : remainingValidNs) / 1_000_000n);
          if (remainingMs <= 0) { this.health(); return; }
          const delayMs = Math.min(this.config.limits.refreshIntervalMs, Math.max(1, Math.floor(remainingMs / 2)));
          await this._sleep(delayMs, loopCancel);
          try { await this._ensureRefreshTask(true); }
          catch { const state = this.health().state; if (state !== RuntimeState.READY && state !== RuntimeState.DEGRADED) return; }
        } catch (error) { if (isContractError(error) && errorCodeOf(error) === "cancelled") return; this.health(); return; }
      }
    } finally { this._cancellations.delete(loopCancel); const completedLoop = this._refreshLoopTask; this._refreshLoopTask = null; this._tasks.delete(completedLoop as Promise<void>); }
  }

  private _monotonicNow(label: string): bigint {
    let value: unknown;
    try { value = this.config.clock.monotonic(); } catch (error) { throw this._normalizeClock(error, label); }
    if (typeof value === "number") { if (!Number.isInteger(value) || value < 0) throw contractError("clock_regression", `${label} monotonic clock must return non-negative integer nanoseconds`); return BigInt(value); }
    if (typeof value !== "bigint" || value < 0n) throw contractError("clock_regression", `${label} monotonic clock must return non-negative integer nanoseconds`);
    return value;
  }

  private _normalizeClock(error: unknown, label: string): ContractError {
    if (isContractError(error)) return error;
    const name = errorName(error);
    return makeClockFailure(name === "TimeoutError" ? "timeout" : "unavailable", `${label} monotonic clock raised ${name}`);
  }

  private _normalizePortException(portName: string, error: unknown): ContractError {
    if (isContractError(error)) return error;
    return contractError(errorName(error) === "TimeoutError" ? "timeout" : "unavailable", `${portName} port raised ${errorName(error)}`);
  }

  private async _runPort<T>(call: (deadline: Deadline, cancellation: Cancellation) => Promise<T>, timeoutMs: number, portName: string, external?: Cancellation): Promise<T> {
    if (this._closed) throw closedError();
    if (external?.cancelled) external.throwIfCancelled();
    const started = this._monotonicNow(portName);
    if (this._closed) throw closedError();
    if (external?.cancelled) external.throwIfCancelled();
    const deadline = Deadline.fromTimeoutMs(timeoutMs, { monotonicNowNs: started });
    const token = new Cancellation();
    let offExternal: (() => void) | null = null;
    if (external !== undefined) {
      offExternal = external.onCancel(() => token.cancel(external.reason));
    }
    if (this._closed || token.cancelled) {
      offExternal?.();
      if (this._closed) throw closedError();
      token.throwIfCancelled();
    }
    this._cancellations.add(token);
    let timer: ReturnType<typeof setTimeout> | undefined;
    let timedOut = false;
    let dispatch!: () => void;
    const dispatchReady = new Promise<void>((resolve) => { dispatch = resolve; });
    const op = dispatchReady.then(() => {
      if (this._closed) throw closedError();
      token.throwIfCancelled();
      return call(deadline, token);
    });
    const cleanup = () => {
      if (timer !== undefined) clearTimeout(timer);
      offExternal?.(); offExternal = null;
      this._cancellations.delete(token);
      this._tasks.delete(op);
    };
    op.then(cleanup, cleanup);
    this._tasks.add(op);
    dispatch();
    try {
      const timeoutPromise = new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          timedOut = true;
          token.cancel("deadline");
          reject(contractError("timeout", "port call exceeded its total deadline"));
        }, timeoutMs);
      });
      const cancelPromise = token.wait().then(() => { throw contractError(timedOut ? "timeout" : "cancelled", timedOut ? "port call exceeded its total deadline" : `operation cancelled: ${token.reason}`); });
      let result: T;
      try { result = await Promise.race([op, timeoutPromise, cancelPromise]); }
      catch (error) {
        const contract = isContractError(error) ? error : contractError("unavailable", `${portName} port raised ${errorName(error)}`);
        const finished = this._monotonicNow(portName);
        if (finished < started) throw contractError("clock_regression", `${portName} monotonic clock moved backwards`);
        if (this._closed && errorCodeOf(contract) !== "runtime_closed") throw closedError();
        if (errorCodeOf(contract) !== "runtime_closed" && errorCodeOf(contract) !== "cancelled" && errorCodeOf(contract) !== "timeout") { token.throwIfCancelled(); deadline.ensureOpen(finished, token); }
        throw contract;
      }
      const finished = this._monotonicNow(portName);
      if (finished < started) throw contractError("clock_regression", `${portName} monotonic clock moved backwards`);
      if (this._closed) throw closedError();
      token.throwIfCancelled(); deadline.ensureOpen(finished, token);
      return result;
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }
  }

  private async _sleep(ms: number, cancellation?: Cancellation): Promise<void> {
    await new Promise<void>((resolve, reject) => {
      let timer: ReturnType<typeof setTimeout> | undefined;
      let off: (() => void) | null = null;
      const finish = () => { if (timer !== undefined) clearTimeout(timer); off?.(); };
      timer = setTimeout(() => { finish(); resolve(); }, ms);
      if (cancellation !== undefined) off = cancellation.onCancel(() => { finish(); reject(contractError("cancelled", `operation cancelled: ${cancellation.reason}`)); });
    });
  }

  private async _acquireSlot(cancellation: Cancellation): Promise<void> {
    cancellation.throwIfCancelled();
    if (this._closed) throw closedError();
    if (this._activeSequences < this.config.limits.maxInFlight) { this._activeSequences += 1; return; }
    if (this._slotWaiters.length >= this.config.limits.maxWaiters) throw contractError("limit_exceeded", "runtime waiter limit reached");
    let off: (() => void) | null = null;
    await new Promise<void>((resolve, reject) => {
      let queued = true;
      const waiter: SlotWaiter = {
        grant: () => {
          if (!queued) return false;
          queued = false;
          off?.();
          resolve();
          return true;
        },
      };
      const remove = () => {
        if (!queued) return;
        queued = false;
        off?.();
        const index = this._slotWaiters.indexOf(waiter);
        if (index !== -1) this._slotWaiters.splice(index, 1);
        reject(contractError("cancelled", `operation cancelled: ${cancellation.reason}`));
      };
      off = cancellation.onCancel(remove);
      if (queued) this._slotWaiters.push(waiter);
    });
    if (this._closed || cancellation.cancelled) {
      this._releaseSlot();
      if (cancellation.cancelled) cancellation.throwIfCancelled();
      throw closedError();
    }
  }

  private _releaseSlot(): void {
    if (this._activeSequences <= 0) return;
    while (this._slotWaiters.length > 0) {
      const waiter = this._slotWaiters.shift()!;
      if (waiter.grant()) return;
    }
    this._activeSequences -= 1;
  }

  private _completeClose(): void {
    this._cancellations.clear(); this._bootstrapTask = null; this._refreshTask = null; this._refreshLoopTask = null;
    this._anchoredClock.clear(); this._state = RuntimeState.EMPTY; this._generation += 1; this._reasonCode = "closed";
    this._reasonMessage = "Runtime was closed and all process-local resources were discarded"; this._capabilities = CapabilitySet.empty();
  }

  private async _finishClose(graceMs: number, cancellation: Cancellation | null): Promise<void> {
    if (this._tasks.size === 0) { this._completeClose(); return; }
    let graceTimer: ReturnType<typeof setTimeout> | undefined;
    let forceTimer: ReturnType<typeof setTimeout> | undefined;
    let forced = false;
    let forceWait: Promise<"stop"> | null = null;
    const graceWait = new Promise<"stop">((resolve) => { graceTimer = setTimeout(() => resolve("stop"), graceMs); });
    const cancelWait = cancellation === null ? new Promise<"stop">(() => {}) : cancellation.wait().then(() => "stop" as const);
    try {
      while (true) {
        if (this._tasks.size === 0) { this._completeClose(); return; }
        const snapshot = [...this._tasks];
        const settled = new Set<Promise<unknown>>();
        const observed = Promise.all(snapshot.map((task) => Promise.resolve(task).then(
          () => { settled.add(task); },
          () => { settled.add(task); },
        )));
        const tasksSettled = observed.then(() => "tasks" as const);
        const outcome = forced
          ? await Promise.race([tasksSettled, forceWait!])
          : await Promise.race([tasksSettled, graceWait, cancelWait]);
        for (const task of settled) this._tasks.delete(task);
        if (outcome === "tasks") continue;
        if (this._tasks.size === 0) { this._completeClose(); return; }
        if (!forced) {
          for (const token of [...this._cancellations]) token.cancel("runtime-close");
          forced = true;
          forceWait = new Promise<"stop">((resolve) => { forceTimer = setTimeout(() => resolve("stop"), FORCE_CLOSE_TIMEOUT_MS); });
          continue;
        }
        break;
      }
      const remaining = this._tasks.size;
      this._state = RuntimeState.EMPTY; this._generation += 1; this._reasonCode = "close_timeout";
      this._reasonMessage = `${remaining} runtime task(s) did not converge after forced cancellation`; this._capabilities = CapabilitySet.empty();
      throw contractError("close_timeout", this._reasonMessage);
    } finally {
      if (graceTimer !== undefined) clearTimeout(graceTimer);
      if (forceTimer !== undefined) clearTimeout(forceTimer);
    }
  }
}

export class FoundationSdk {
  static async bootstrap(config: SdkConfig, options?: { cancellation?: Cancellation }): Promise<Runtime> {
    const runtime = new Runtime(config);
    await runtime.bootstrap(options?.cancellation);
    return runtime;
  }
}
