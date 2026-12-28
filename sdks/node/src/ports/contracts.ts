import { createHash } from "node:crypto";
import { ContractError } from "@foundation/sdk-core";

import { contractError, errorName, isContractError, isRecord, requireDate } from "../runtime/errors.js";
import { publicKeyThumbprint } from "../trust/pin.js";

export const MAX_REVISION = (1n << 64n) - 1n;
export type Numeric = number | bigint;
const CANONICAL_ID = /^[a-z][a-z0-9_-]{0,127}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const CAPABILITY = /^urn:omni:capability:(?:[a-z][a-z0-9-]{0,62}(?:\.[a-z][a-z0-9-]{0,62})*|tenant-[a-z][a-z0-9-]{0,55}:[a-z][a-z0-9-]{0,62}(?:\.[a-z][a-z0-9-]{0,62})*):[a-z][a-z0-9-]{0,62}(?:\.[a-z][a-z0-9-]{0,62})*$/;

export function revisionNumber(value: unknown, label: string): Numeric {
  if (typeof value === "bigint") {
    if (value < 0n || value > MAX_REVISION) throw contractError("invalid_request", `${label} must be an unsigned 64-bit integer`);
    return value;
  }
  if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0) {
    if (BigInt(value) > MAX_REVISION) throw contractError("invalid_request", `${label} must be an unsigned 64-bit integer`);
    return value;
  }
  throw contractError("invalid_request", `${label} must be an unsigned 64-bit integer`);
}

export function toBigInt(value: Numeric): bigint {
  return typeof value === "bigint" ? value : BigInt(value);
}

export function isDigestString(value: unknown): value is string {
  return typeof value === "string" && DIGEST.test(value);
}

export function isCanonicalCapability(value: unknown): value is string {
  return typeof value === "string" && value.length <= 512 && CAPABILITY.test(value);
}

function positiveInt(value: unknown, label: string, maximum?: number): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value <= 0) {
    throw contractError("invalid_request", `${label} must be a finite positive integer`);
  }
  if (maximum !== undefined && value > maximum) {
    throw contractError("invalid_request", `${label} exceeds maximum ${maximum}`);
  }
  return value;
}

export enum KeyPurpose {
  CONTEXT_ENVELOPE = "context_envelope",
  ASYNC_CONTEXT_RECORD = "async_context_record",
  DELEGATION_GRANT = "delegation_grant",
  AUDIT_RECORD = "audit_record",
  USAGE_RECORD = "usage_record",
  CLOUD_EVENT = "cloud_event",
}

export enum EndpointPurpose {
  BOOTSTRAP = "bootstrap",
  ATTESTATION = "attestation",
  SNAPSHOT = "snapshot",
}

export enum ReplayDisposition {
  NEW = "new",
  REPLAY = "replay",
  CONFLICT = "conflict",
}

const KEY_PURPOSES = new Set<string>(Object.values(KeyPurpose));
const ENDPOINT_PURPOSES = new Set<string>(Object.values(EndpointPurpose));

export function isKeyPurpose(value: unknown): value is KeyPurpose {
  return typeof value === "string" && KEY_PURPOSES.has(value);
}

export function isEndpointPurpose(value: unknown): value is EndpointPurpose {
  return typeof value === "string" && ENDPOINT_PURPOSES.has(value);
}

export class PortBinding {
  readonly trustDomain: string;
  readonly serviceId: string;
  readonly workloadId: string;

  constructor(trustDomain: string, serviceId: string, workloadId: string) {
    for (const [label, value] of [["trust_domain", trustDomain], ["service_id", serviceId], ["workload_id", workloadId]] as const) {
      if (typeof value !== "string" || !CANONICAL_ID.test(value)) {
        throw contractError("invalid_request", `${label} must be a canonical id`);
      }
    }
    this.trustDomain = trustDomain;
    this.serviceId = serviceId;
    this.workloadId = workloadId;
    Object.freeze(this);
  }

  equals(other: PortBinding): boolean {
    return other instanceof PortBinding
      && other.trustDomain === this.trustDomain
      && other.serviceId === this.serviceId
      && other.workloadId === this.workloadId;
  }
}

export class Cancellation {
  private _cancelled = false;
  private _reason = "cancelled";
  private readonly _callbacks = new Set<() => void>();

  get cancelled(): boolean {
    return this._cancelled;
  }

  get reason(): string {
    return this._reason;
  }

  cancel(reason = "cancelled"): void {
    if (this._cancelled) return;
    if (typeof reason !== "string" || reason.length === 0 || reason.length > 256) {
      throw contractError("invalid_request", "cancellation reason must be a non-empty bounded string");
    }
    this._reason = reason;
    this._cancelled = true;
    for (const callback of [...this._callbacks]) {
      try { callback(); } catch { /* listener errors cannot block cancellation */ }
    }
    this._callbacks.clear();
  }

  throwIfCancelled(): void {
    if (this._cancelled) throw contractError("cancelled", `operation cancelled: ${this._reason}`);
  }

  wait(): Promise<void> {
    if (this._cancelled) return Promise.resolve();
    return new Promise((resolve) => this._callbacks.add(resolve));
  }

  onCancel(callback: () => void): () => void {
    if (this._cancelled) {
      callback();
      return () => {};
    }
    this._callbacks.add(callback);
    return () => { this._callbacks.delete(callback); };
  }
}

export class Deadline {
  readonly monotonicDeadlineNs: bigint;

  constructor(monotonicDeadlineNs: Numeric) {
    if (typeof monotonicDeadlineNs === "number" && !Number.isSafeInteger(monotonicDeadlineNs)) {
      throw contractError("invalid_request", "monotonic deadline must be an integer");
    }
    const value = toBigInt(monotonicDeadlineNs);
    if (value < 0n) throw contractError("invalid_request", "monotonic deadline must be non-negative");
    this.monotonicDeadlineNs = value;
    Object.freeze(this);
  }

  static fromTimeoutMs(timeoutMs: number, options: { monotonicNowNs: Numeric }): Deadline {
    const timeout = positiveInt(timeoutMs, "timeout_ms");
    const now = toBigInt(options.monotonicNowNs);
    if (now < 0n) throw contractError("invalid_request", "monotonic_now_ns must be a non-negative integer");
    return new Deadline(now + BigInt(timeout) * 1_000_000n);
  }

  remainingNs(monotonicNowNs: Numeric): bigint {
    return this.monotonicDeadlineNs - toBigInt(monotonicNowNs);
  }

  ensureOpen(monotonicNowNs: Numeric, cancellation: Cancellation): void {
    cancellation.throwIfCancelled();
    if (this.remainingNs(monotonicNowNs) <= 0n) throw contractError("timeout", "operation deadline exceeded");
  }
}

export class Signature {
  readonly keyRef: string;
  readonly purpose: KeyPurpose;
  readonly algorithm: string;
  readonly value: Uint8Array;

  constructor(keyRef: string, purpose: KeyPurpose, algorithm: string, value: Uint8Array) {
    if (typeof keyRef !== "string" || keyRef.length === 0 || keyRef.length > 512) throw contractError("invalid_request", "key_ref must be a non-empty bounded string");
    if (!isKeyPurpose(purpose)) throw contractError("invalid_request", "signature purpose must be a restricted KeyPurpose");
    if (algorithm !== "EdDSA") throw contractError("invalid_request", "KeyProvider may only return EdDSA signatures");
    if (!(value instanceof Uint8Array) || value.length !== 64) throw contractError("integrity_error", "Ed25519 signature bytes must be exactly 64 bytes");
    this.keyRef = keyRef; this.purpose = purpose; this.algorithm = algorithm; this.value = value;
    Object.freeze(this);
  }
}

export class KeyMetadata {
  readonly keyRef: string;
  readonly publicJwk: Readonly<Record<string, string>>;
  readonly thumbprint: string;
  readonly purposes: ReadonlySet<KeyPurpose>;

  constructor(keyRef: string, publicJwk: Readonly<Record<string, string>>, thumbprint: string, purposes: ReadonlySet<KeyPurpose>) {
    if (typeof keyRef !== "string" || keyRef.length === 0 || keyRef.length > 512) throw contractError("invalid_request", "key_ref must be a non-empty bounded string");
    if (!isRecord(publicJwk) || Object.keys(publicJwk).length === 0) throw contractError("invalid_request", "public_jwk must be a non-empty mapping");
    const jwk = publicJwk as Record<string, string>;
    if (Object.keys(jwk).length !== 3 || Object.keys(jwk).some((k) => !["kty", "crv", "x"].includes(k)) || Object.values(jwk).some((v) => typeof v !== "string")) {
      throw contractError("invalid_request", "public_jwk must be a closed Ed25519 JWK");
    }
    if (!/^[A-Za-z0-9_-]{43}$/.test(thumbprint)) throw contractError("invalid_request", "thumbprint must be a canonical RFC 7638 thumbprint");
    if (publicKeyThumbprint(jwk) !== thumbprint) throw contractError("integrity_error", "thumbprint does not match public_jwk");
    if (!(purposes instanceof Set) || purposes.size === 0 || [...purposes].some((item) => !isKeyPurpose(item))) {
      throw contractError("invalid_request", "KeyMetadata purposes must be a non-empty restricted set");
    }
    this.keyRef = keyRef; this.publicJwk = Object.freeze({ ...jwk }); this.thumbprint = thumbprint; this.purposes = new Set(purposes);
    Object.freeze(this);
  }
}

export interface SnapshotWatermarkInit {
  policyRevision: Numeric; policyHeadRevision: Numeric; identityRevision: Numeric; identityEpoch: Numeric;
  trustRevision: Numeric; trustEpoch: Numeric; registrationRevision: Numeric; revocationOrdinal: Numeric; digest: string;
}

export class SnapshotWatermark {
  readonly policyRevision: Numeric; readonly policyHeadRevision: Numeric; readonly identityRevision: Numeric;
  readonly identityEpoch: Numeric; readonly trustRevision: Numeric; readonly trustEpoch: Numeric;
  readonly registrationRevision: Numeric; readonly revocationOrdinal: Numeric; readonly digest: string;

  constructor(init: SnapshotWatermarkInit) {
    this.policyRevision = revisionNumber(init.policyRevision, "policy_revision");
    this.policyHeadRevision = revisionNumber(init.policyHeadRevision, "policy_head_revision");
    this.identityRevision = revisionNumber(init.identityRevision, "identity_revision");
    this.identityEpoch = revisionNumber(init.identityEpoch, "identity_epoch");
    this.trustRevision = revisionNumber(init.trustRevision, "trust_revision");
    this.trustEpoch = revisionNumber(init.trustEpoch, "trust_epoch");
    this.registrationRevision = revisionNumber(init.registrationRevision, "registration_revision");
    this.revocationOrdinal = revisionNumber(init.revocationOrdinal, "revocation_ordinal");
    if (!isDigestString(init.digest)) throw contractError("invalid_request", "watermark digest must be a canonical sha256 digest");
    this.digest = init.digest;
    Object.freeze(this);
  }

  orderedValues(): bigint[] {
    return [this.policyRevision, this.policyHeadRevision, this.identityRevision, this.identityEpoch, this.trustRevision,
      this.trustEpoch, this.registrationRevision, this.revocationOrdinal].map((x) => toBigInt(x));
  }
}

export function ensureWatermarkNotLower(previous: SnapshotWatermark | null, candidate: SnapshotWatermark): void {
  if (!(candidate instanceof SnapshotWatermark)) throw contractError("invalid_request", "candidate watermark must be SnapshotWatermark");
  if (previous === null) return;
  if (!(previous instanceof SnapshotWatermark)) throw contractError("invalid_request", "previous watermark must be SnapshotWatermark");
  const old = previous.orderedValues(); const next = candidate.orderedValues();
  for (let i = 0; i < old.length; i += 1) {
    if (old[i]! > next[i]!) throw contractError("revision_conflict", "snapshot watermark regressed");
  }
  if (old.every((value, index) => value === next[index]) && previous.digest !== candidate.digest) {
    throw contractError("integrity_error", "same snapshot watermark cannot change digest");
  }
}

export interface VerifiedMaterialBundleInit {
  snapshotBytes: Uint8Array; snapshotDigest: string; watermark: SnapshotWatermark; trustDomain: string; serviceId: string; workloadId: string;
  attestationId: string; issuedAt: Date; validUntil: Date; maxStaleMs: number; capabilities: ReadonlySet<string>;
}
export class VerifiedMaterialBundle {
  readonly snapshotBytes: Uint8Array; readonly snapshotDigest: string; readonly watermark: SnapshotWatermark;
  readonly trustDomain: string; readonly serviceId: string; readonly workloadId: string; readonly attestationId: string;
  readonly issuedAt: Date; readonly validUntil: Date; readonly maxStaleMs: number; readonly capabilities: ReadonlySet<string>;

  constructor(init: VerifiedMaterialBundleInit) {
    if (!(init.snapshotBytes instanceof Uint8Array) || init.snapshotBytes.length === 0) throw contractError("invalid_request", "snapshot_bytes must be non-empty bytes");
    if (!isDigestString(init.snapshotDigest)) throw contractError("invalid_request", "snapshot_digest must be a canonical sha256 digest");
    if (sha256Digest(init.snapshotBytes) !== init.snapshotDigest) throw contractError("integrity_error", "snapshot_digest does not match snapshot_bytes");
    if (!(init.watermark instanceof SnapshotWatermark)) throw contractError("invalid_request", "watermark must be SnapshotWatermark");
    if (init.snapshotDigest !== init.watermark.digest) throw contractError("integrity_error", "snapshot digest differs from watermark digest");
    const binding = new PortBinding(init.trustDomain, init.serviceId, init.workloadId);
    if (typeof init.attestationId !== "string" || init.attestationId.length === 0 || init.attestationId.length > 128) throw contractError("invalid_request", "attestation_id must be a bounded non-empty string");
    const issued = requireDate(init.issuedAt, "issued_at"); const valid = requireDate(init.validUntil, "valid_until");
    if (issued.getTime() >= valid.getTime()) throw contractError("integrity_error", "material validity window is empty");
    if (typeof init.maxStaleMs !== "number" || !Number.isInteger(init.maxStaleMs) || init.maxStaleMs < 0) throw contractError("invalid_request", "max_stale_ms must be a non-negative integer");
    if (!(init.capabilities instanceof Set) || [...init.capabilities].some((item) => !isCanonicalCapability(item))) throw contractError("invalid_request", "capabilities must be a set of canonical capability ids");
    this.snapshotBytes = init.snapshotBytes; this.snapshotDigest = init.snapshotDigest; this.watermark = init.watermark;
    this.trustDomain = binding.trustDomain; this.serviceId = binding.serviceId; this.workloadId = binding.workloadId;
    this.attestationId = init.attestationId; this.issuedAt = issued; this.validUntil = valid; this.maxStaleMs = init.maxStaleMs; this.capabilities = new Set(init.capabilities);
    Object.freeze(this);
  }
}

export class CoreEndpoint {
  readonly purpose: EndpointPurpose; readonly uri: string;
  constructor(purpose: EndpointPurpose, uri: string) {
    if (!isEndpointPurpose(purpose)) throw contractError("invalid_request", "endpoint purpose must be EndpointPurpose");
    if (typeof uri !== "string" || uri.length === 0 || uri.length > 2048) throw contractError("invalid_request", "endpoint uri must be a bounded non-empty string");
    this.purpose = purpose; this.uri = uri; Object.freeze(this);
  }
}

export class HttpRequest {
  readonly purpose: EndpointPurpose; readonly method: "GET" | "POST"; readonly uri: string; readonly headers: readonly (readonly [string, string])[]; readonly body: Uint8Array;
  constructor(purpose: EndpointPurpose, method: "GET" | "POST", uri: string, headers: readonly (readonly [string, string])[], body: Uint8Array) {
    if (!isEndpointPurpose(purpose)) throw contractError("invalid_request", "request purpose must be EndpointPurpose");
    if (method !== "GET" && method !== "POST") throw contractError("invalid_request", "HttpTransport supports only GET and POST");
    if (typeof uri !== "string" || uri.length === 0 || uri.length > 2048) throw contractError("invalid_request", "request uri must be a bounded non-empty string");
    if (!Array.isArray(headers) || headers.some((item) => !Array.isArray(item) || item.length !== 2 || item.some((p) => typeof p !== "string" || p.length === 0 || p.includes("\r") || p.includes("\n")))) throw contractError("invalid_request", "headers must be safe string pairs");
    if (!(body instanceof Uint8Array)) throw contractError("invalid_request", "request body must be bytes");
    this.purpose = purpose; this.method = method; this.uri = uri; this.headers = headers; this.body = body; Object.freeze(this);
  }
}

export class HttpLimits {
  readonly poolMs: number; readonly connectMs: number; readonly writeMs: number; readonly readMs: number; readonly totalMs: number; readonly maxRequestBytes: number; readonly maxResponseBytes: number;
  constructor(poolMs: number, connectMs: number, writeMs: number, readMs: number, totalMs: number, maxRequestBytes: number, maxResponseBytes: number) {
    for (const value of [poolMs, connectMs, writeMs, readMs, totalMs]) positiveInt(value, "HTTP stage budget");
    if (poolMs > totalMs || connectMs > totalMs || writeMs > totalMs || readMs > totalMs) throw contractError("invalid_request", "HTTP stage budget exceeds total_ms");
    this.poolMs = poolMs; this.connectMs = connectMs; this.writeMs = writeMs; this.readMs = readMs; this.totalMs = totalMs;
    this.maxRequestBytes = positiveInt(maxRequestBytes, "max_request_bytes"); this.maxResponseBytes = positiveInt(maxResponseBytes, "max_response_bytes"); Object.freeze(this);
  }
}

export class HttpStageTimings {
  readonly poolMs: number; readonly connectMs: number; readonly writeMs: number; readonly readMs: number; readonly totalMs: number;
  constructor(poolMs: number, connectMs: number, writeMs: number, readMs: number, totalMs: number) {
    for (const value of [poolMs, connectMs, writeMs, readMs, totalMs]) if (typeof value !== "number" || !Number.isInteger(value) || value < 0) throw contractError("invalid_request", "HTTP timing must be a non-negative integer");
    this.poolMs = poolMs; this.connectMs = connectMs; this.writeMs = writeMs; this.readMs = readMs; this.totalMs = totalMs; Object.freeze(this);
  }
}

export class HttpResponse {
  readonly status: number; readonly headers: readonly (readonly [string, string])[]; readonly body: Uint8Array; readonly timings: HttpStageTimings;
  constructor(status: number, headers: readonly (readonly [string, string])[], body: Uint8Array, timings: HttpStageTimings) {
    if (!Number.isInteger(status) || status < 100 || status > 599) throw contractError("invalid_request", "HTTP status must be in 100..599");
    if (!Array.isArray(headers) || headers.some((item) => !Array.isArray(item) || item.length !== 2 || item.some((p) => typeof p !== "string" || p.length === 0 || p.includes("\r") || p.includes("\n")))) throw contractError("invalid_request", "response headers must be safe string pairs");
    if (!(body instanceof Uint8Array)) throw contractError("invalid_request", "response body must be bytes");
    if (!(timings instanceof HttpStageTimings)) throw contractError("invalid_request", "response timings must be HttpStageTimings");
    this.status = status; this.headers = headers; this.body = body; this.timings = timings; Object.freeze(this);
  }
}

export interface Clock { wallTime(): Date; monotonic(): Numeric; }
export interface KeyProvider {
  binding: PortBinding; purposes: ReadonlySet<KeyPurpose>; productionBacked: boolean;
  sign(keyRef: string, payload: Uint8Array, purpose: KeyPurpose, options: { deadline: Deadline; cancellation: Cancellation }): Promise<Signature>;
  publicMetadata(keyRef: string, options: { deadline: Deadline; cancellation: Cancellation }): Promise<KeyMetadata>;
}
export interface SnapshotStore {
  binding: PortBinding; productionBacked: boolean; persistent: boolean; atomicCompareAndSave: boolean;
  load(options: { deadline: Deadline; cancellation: Cancellation }): Promise<VerifiedMaterialBundle | null>;
  compareAndSave(expected: SnapshotWatermark | null, bundle: VerifiedMaterialBundle, options: { deadline: Deadline; cancellation: Cancellation }): Promise<SnapshotWatermark>;
}
export interface ReplayStore {
  binding: PortBinding; productionBacked: boolean; persistentCrossInstance: boolean; atomic: boolean;
  consume(namespace: string, key: string, bindingDigest: string, ttlMs: number, options: { deadline: Deadline; cancellation: Cancellation }): Promise<ReplayDisposition>;
}
export interface HttpTransport {
  binding: PortBinding; purposes: ReadonlySet<EndpointPurpose>; productionBacked: boolean;
  send(request: HttpRequest, limits: HttpLimits, options: { deadline: Deadline; cancellation: Cancellation }): Promise<HttpResponse>;
}

export function sha256Digest(bytes: Uint8Array): string {
  return "sha256:" + createHash("sha256").update(bytes).digest("hex");
}

function monotonicSample(clock: Clock, label: string): bigint {
  let value: unknown;
  try { value = clock.monotonic(); }
  catch (error) {
    if (isContractError(error)) throw error;
    throw contractError(errorName(error) === "TimeoutError" ? "timeout" : "unavailable", `${label} monotonic clock raised ${errorName(error)}`);
  }
  if ((typeof value !== "number" && typeof value !== "bigint") || (typeof value === "number" && (!Number.isInteger(value) || value < 0)) || (typeof value === "bigint" && value < 0n)) {
    throw contractError("clock_regression", `${label} monotonic clock must return a non-negative integer nanosecond value`);
  }
  return toBigInt(value as Numeric);
}

function ensureMonotonicProgress(started: bigint, finished: bigint, label: string): void {
  if (finished < started) throw contractError("clock_regression", `${label} monotonic clock moved backwards`);
}

async function awaitPort<T>(portName: string, operation: () => Promise<T>, options: { clock: Clock; deadline: Deadline; cancellation: Cancellation }): Promise<{ value: T; started: bigint; finished: bigint }> {
  const started = monotonicSample(options.clock, portName);
  options.deadline.ensureOpen(started, options.cancellation);
  let result: T;
  try { result = await operation(); }
  catch (error) {
    const finished = monotonicSample(options.clock, portName);
    ensureMonotonicProgress(started, finished, portName);
    options.cancellation.throwIfCancelled();
    options.deadline.ensureOpen(finished, options.cancellation);
    if (isContractError(error)) throw error;
    const code = errorName(error) === "TimeoutError" ? "timeout" : "unavailable";
    throw contractError(code, `${portName} port raised ${errorName(error)}`);
  }
  const finished = monotonicSample(options.clock, portName);
  ensureMonotonicProgress(started, finished, portName);
  options.cancellation.throwIfCancelled();
  options.deadline.ensureOpen(finished, options.cancellation);
  return { value: result, started, finished };
}

export function validateReplayArguments(namespace: string, key: string, bindingDigest: string, ttlMs: number): void {
  if (typeof namespace !== "string" || !CANONICAL_ID.test(namespace)) throw contractError("invalid_request", "replay namespace must be a canonical id");
  if (typeof key !== "string" || key.length < 1 || key.length > 512 || key.includes("\u0000")) throw contractError("invalid_request", "replay key must be a bounded non-empty string");
  if (!isDigestString(bindingDigest)) throw contractError("invalid_request", "binding_digest must be a canonical sha256 digest");
  if (typeof ttlMs !== "number" || !Number.isFinite(ttlMs) || ttlMs <= 0 || ttlMs > 86_400_000) throw contractError("invalid_request", "replay ttl must be positive and at most one day");
}

export async function consumeReplayOnce(store: ReplayStore, input: {
  expectedBinding: PortBinding; namespace: string; key: string; bindingDigest: string; ttlMs: number; clock: Clock; deadline: Deadline; cancellation: Cancellation;
}): Promise<ReplayDisposition> {
  validateReplayArguments(input.namespace, input.key, input.bindingDigest, input.ttlMs);
  if (!(store.binding instanceof PortBinding) || !store.binding.equals(input.expectedBinding)) throw contractError("invalid_request", "ReplayStore binding differs from the configured resource binding");
  const { value: disposition } = await awaitPort("ReplayStore", () => store.consume(input.namespace, input.key, input.bindingDigest, input.ttlMs, { deadline: input.deadline, cancellation: input.cancellation }), { clock: input.clock, deadline: input.deadline, cancellation: input.cancellation });
  if (disposition === ReplayDisposition.NEW) return disposition;
  if (disposition === ReplayDisposition.REPLAY) throw contractError("replay_detected", "replay was already consumed");
  if (disposition === ReplayDisposition.CONFLICT) throw contractError("replay_conflict", "replay binding conflicts with an existing consumption");
  throw contractError("integrity_error", "ReplayStore returned an unknown disposition");
}

export function validateHttpExchange(request: HttpRequest, limits: HttpLimits, response: HttpResponse, samples: { startedMonotonicNs: Numeric; finishedMonotonicNs: Numeric }): void {
  if (!(request instanceof HttpRequest)) throw contractError("invalid_request", "request must be HttpRequest");
  if (!(limits instanceof HttpLimits)) throw contractError("invalid_request", "limits must be HttpLimits");
  if (!(response instanceof HttpResponse)) throw contractError("integrity_error", "HttpTransport must return HttpResponse");
  const started = toBigInt(samples.startedMonotonicNs); const finished = toBigInt(samples.finishedMonotonicNs);
  ensureMonotonicProgress(started, finished, "HTTP");
  if (request.body.length > limits.maxRequestBytes) throw contractError("limit_exceeded", "request body exceeds configured limit");
  if (response.body.length > limits.maxResponseBytes) throw contractError("limit_exceeded", "response body exceeds configured limit");
  const t = response.timings;
  const pairs: [number, number, string][] = [[t.poolMs, limits.poolMs, "pool_ms"], [t.connectMs, limits.connectMs, "connect_ms"], [t.writeMs, limits.writeMs, "write_ms"], [t.readMs, limits.readMs, "read_ms"], [t.totalMs, limits.totalMs, "total_ms"]];
  for (const [actual, cap, label] of pairs) if (actual > cap) throw contractError("timeout", `HTTP ${label} budget exceeded`);
  if (t.totalMs < Math.max(t.poolMs + t.connectMs + t.writeMs + t.readMs, t.poolMs, t.connectMs, t.writeMs, t.readMs)) throw contractError("integrity_error", "HTTP total timing is inconsistent with stage timings");
  if (finished - started > BigInt(limits.totalMs) * 1_000_000n) throw contractError("timeout", "HTTP call exceeded total deadline");
}

export async function callHttpTransport(transport: HttpTransport, request: HttpRequest, limits: HttpLimits, options: { clock: Clock; deadline: Deadline; cancellation: Cancellation }): Promise<HttpResponse> {
  if (!(request instanceof HttpRequest) || !(limits instanceof HttpLimits)) throw contractError("invalid_request", "HttpTransport call requires HttpRequest and HttpLimits");
  if (!transport.purposes.has(request.purpose)) throw contractError("invalid_request", "HTTP transport purpose is not allowed");
  const { value: response, started, finished } = await awaitPort("HttpTransport", () => transport.send(request, limits, { deadline: options.deadline, cancellation: options.cancellation }), options);
  validateHttpExchange(request, limits, response, { startedMonotonicNs: started, finishedMonotonicNs: finished });
  return response;
}

export async function signWithKeyProvider(provider: KeyProvider, keyRef: string, payload: Uint8Array, purpose: KeyPurpose, options: { clock: Clock; deadline: Deadline; cancellation: Cancellation }): Promise<Signature> {
  if (typeof keyRef !== "string" || keyRef.length === 0 || keyRef.length > 512) throw contractError("invalid_request", "key_ref must be a non-empty bounded string");
  if (!(payload instanceof Uint8Array) || payload.length === 0 || payload.length > 16 * 1024 * 1024) throw contractError("invalid_request", "payload must be non-empty bounded bytes");
  if (!isKeyPurpose(purpose) || !provider.purposes.has(purpose)) throw contractError("forbidden", "key purpose is not authorized for this provider");
  const { value: signature } = await awaitPort("KeyProvider", () => provider.sign(keyRef, payload, purpose, { deadline: options.deadline, cancellation: options.cancellation }), options);
  if (!(signature instanceof Signature) || signature.keyRef !== keyRef || signature.purpose !== purpose) throw contractError("integrity_error", "KeyProvider result does not match the request");
  return signature;
}
