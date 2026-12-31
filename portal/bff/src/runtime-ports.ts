import { closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { randomBytes, sign as cryptoSign } from "node:crypto";
import http from "node:http";
import https from "node:https";
import path from "node:path";

import { ContractError } from "@foundation/sdk-core";
import {
  AnchoredClock,
  BootstrapTrustPin,
  Cancellation,
  CoreEndpoint,
  Deadline,
  EndpointPurpose,
  HttpLimits,
  HttpRequest,
  HttpResponse,
  HttpStageTimings,
  KeyMetadata,
  KeyPurpose,
  PortBinding,
  ReplayDisposition,
  RuntimeLimits,
  SdkConfig,
  Signature,
  SigningKeyBinding,
  SnapshotWatermark,
  SystemClock,
  VerifiedMaterialBundle,
  contractError,
  ensureWatermarkNotLower,
} from "@foundation/sdk-node";
import type {
  BootstrapAuthority,
  BootstrapRequest,
  Clock,
  HttpTransport,
  KeyProvider,
  ReplayStore,
  SnapshotStore,
  VerifiedBootstrap,
} from "@foundation/sdk-node";

import type { CoreEndpointsConfig, PortalProfile } from "./config.js";
import { PortalDatabase } from "./db.js";
import { assertStateDir, loadBootstrapPinFile, loadEd25519PrivateKeyFile } from "./keys.js";
import type { LoadedManifest, ProtectedSigningKey } from "./keys.js";
import { PgReplayStore } from "./store.js";

export const PORTAL_WORKLOAD_KEY_REF = "portal-workload-context-key";

export class PortalClock implements Clock {
  private readonly system: SystemClock;
  private readonly anchored: AnchoredClock;
  private readonly anchor: ReturnType<AnchoredClock["capture"]>;

  constructor(start?: Date) {
    this.system = new SystemClock();
    this.anchored = new AnchoredClock(this.system);
    this.anchor = start === undefined ? this.anchored.capture() : this.anchored.capture(start);
  }

  wallTime(): Date {
    return this.anchored.effectiveNow(this.anchor);
  }

  monotonic(): bigint {
    return this.system.monotonic();
  }

  now(): Date {
    return this.wallTime();
  }
}

export class ProtectedFileKeyProvider implements KeyProvider {
  readonly binding: PortBinding;
  readonly purposes: ReadonlySet<KeyPurpose> = new Set([KeyPurpose.CONTEXT_ENVELOPE]);
  readonly productionBacked = true;
  private readonly key: ProtectedSigningKey;
  private readonly keyRef: string;

  constructor(binding: PortBinding, keyRef: string, keyFile: string) {
    this.binding = binding;
    this.keyRef = keyRef;
    this.key = loadEd25519PrivateKeyFile(keyFile, "workload key file");
  }

  get thumbprint(): string {
    return this.key.thumbprint;
  }

  async sign(
    keyRef: string,
    payload: Uint8Array,
    purpose: KeyPurpose,
    options: { deadline: Deadline; cancellation: Cancellation },
  ): Promise<Signature> {
    options.cancellation.throwIfCancelled();
    if (keyRef !== this.keyRef) throw contractError("invalid_request", "unknown key reference");
    if (purpose !== KeyPurpose.CONTEXT_ENVELOPE || !this.purposes.has(purpose)) {
      throw contractError("forbidden", "key purpose is not authorized");
    }
    if (!(payload instanceof Uint8Array) || payload.length === 0 || payload.length > 16 * 1024 * 1024) {
      throw contractError("invalid_request", "signing payload is invalid");
    }
    let signature: Buffer;
    try {
      signature = cryptoSign(null, payload, this.key.privateKey);
    } catch {
      throw contractError("unavailable", "signing operation failed");
    }
    options.cancellation.throwIfCancelled();
    return new Signature(this.keyRef, purpose, "EdDSA", new Uint8Array(signature));
  }

  async publicMetadata(
    keyRef: string,
    options: { deadline: Deadline; cancellation: Cancellation },
  ): Promise<KeyMetadata> {
    options.cancellation.throwIfCancelled();
    if (keyRef !== this.keyRef) throw contractError("invalid_request", "unknown key reference");
    return new KeyMetadata(this.keyRef, this.key.publicJwk, this.key.thumbprint, this.purposes);
  }
}

interface SerializedBundle {
  snapshotBytes: string;
  snapshotDigest: string;
  watermark: {
    policyRevision: string;
    policyHeadRevision: string;
    identityRevision: string;
    identityEpoch: string;
    trustRevision: string;
    trustEpoch: string;
    registrationRevision: string;
    revocationOrdinal: string;
    digest: string;
  };
  trustDomain: string;
  serviceId: string;
  workloadId: string;
  attestationId: string;
  issuedAt: string;
  validUntil: string;
  maxStaleMs: number;
  capabilities: string[];
}

function serializeBundle(bundle: VerifiedMaterialBundle): SerializedBundle {
  const wm = bundle.watermark;
  return {
    snapshotBytes: Buffer.from(bundle.snapshotBytes).toString("base64"),
    snapshotDigest: bundle.snapshotDigest,
    watermark: {
      policyRevision: String(wm.policyRevision),
      policyHeadRevision: String(wm.policyHeadRevision),
      identityRevision: String(wm.identityRevision),
      identityEpoch: String(wm.identityEpoch),
      trustRevision: String(wm.trustRevision),
      trustEpoch: String(wm.trustEpoch),
      registrationRevision: String(wm.registrationRevision),
      revocationOrdinal: String(wm.revocationOrdinal),
      digest: wm.digest,
    },
    trustDomain: bundle.trustDomain,
    serviceId: bundle.serviceId,
    workloadId: bundle.workloadId,
    attestationId: bundle.attestationId,
    issuedAt: bundle.issuedAt.toISOString(),
    validUntil: bundle.validUntil.toISOString(),
    maxStaleMs: bundle.maxStaleMs,
    capabilities: [...bundle.capabilities],
  };
}

function deserializeBundle(value: unknown): VerifiedMaterialBundle {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw contractError("integrity_error", "snapshot store entry is malformed");
  }
  const record = value as Record<string, unknown>;
  const watermarkRecord = record.watermark as Record<string, unknown> | undefined;
  if (typeof watermarkRecord !== "object" || watermarkRecord === null) {
    throw contractError("integrity_error", "snapshot watermark is malformed");
  }
  const numeric = (input: unknown): bigint => {
    if (typeof input !== "string" || !/^(?:0|[1-9][0-9]{0,19})$/.test(input)) {
      throw contractError("integrity_error", "snapshot watermark value is malformed");
    }
    return BigInt(input);
  };
  return new VerifiedMaterialBundle({
    snapshotBytes: new Uint8Array(Buffer.from(String(record.snapshotBytes), "base64")),
    snapshotDigest: String(record.snapshotDigest),
    watermark: new SnapshotWatermark({
      policyRevision: numeric(watermarkRecord.policyRevision),
      policyHeadRevision: numeric(watermarkRecord.policyHeadRevision),
      identityRevision: numeric(watermarkRecord.identityRevision),
      identityEpoch: numeric(watermarkRecord.identityEpoch),
      trustRevision: numeric(watermarkRecord.trustRevision),
      trustEpoch: numeric(watermarkRecord.trustEpoch),
      registrationRevision: numeric(watermarkRecord.registrationRevision),
      revocationOrdinal: numeric(watermarkRecord.revocationOrdinal),
      digest: String(watermarkRecord.digest),
    }),
    trustDomain: String(record.trustDomain),
    serviceId: String(record.serviceId),
    workloadId: String(record.workloadId),
    attestationId: String(record.attestationId),
    issuedAt: new Date(String(record.issuedAt)),
    validUntil: new Date(String(record.validUntil)),
    maxStaleMs: Number(record.maxStaleMs),
    capabilities: new Set(Array.isArray(record.capabilities) ? record.capabilities.map((item) => String(item)) : []),
  });
}

function watermarksEqual(left: SnapshotWatermark, right: SnapshotWatermark): boolean {
  const a = left.orderedValues();
  const b = right.orderedValues();
  if (a.length !== b.length) return false;
  for (let index = 0; index < a.length; index += 1) {
    if (a[index] !== b[index]) return false;
  }
  return left.digest === right.digest;
}

export class FileSnapshotStore implements SnapshotStore {
  readonly binding: PortBinding;
  readonly productionBacked = true;
  readonly persistent = true;
  readonly atomicCompareAndSave = true;
  private readonly directory: string;
  private readonly snapshotPath: string;
  private readonly lockPath: string;

  constructor(binding: PortBinding, directory: string) {
    this.binding = binding;
    this.directory = directory;
    assertStateDir(directory);
    this.snapshotPath = path.join(directory, "snapshot.json");
    this.lockPath = path.join(directory, "snapshot.lock");
  }

  private readCurrent(): VerifiedMaterialBundle | null {
    if (!existsSync(this.snapshotPath)) return null;
    let raw: unknown;
    try {
      raw = JSON.parse(readFileSync(this.snapshotPath, "utf8"));
    } catch {
      throw contractError("integrity_error", "snapshot store entry is not valid JSON");
    }
    const bundle = deserializeBundle(raw);
    if (!bundle.trustDomain || !bundle.serviceId || !bundle.workloadId) {
      throw contractError("integrity_error", "snapshot bundle identity is incomplete");
    }
    const binding = new PortBinding(bundle.trustDomain, bundle.serviceId, bundle.workloadId);
    if (!binding.equals(this.binding)) {
      throw contractError("integrity_error", "snapshot bundle binding differs from the configured binding");
    }
    return bundle;
  }

  private acquireLock(deadlineMs: number, cancellation: Cancellation): number {
    const start = Date.now();
    while (true) {
      cancellation.throwIfCancelled();
      try {
        return openSync(this.lockPath, "wx", 0o600);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
        if (Date.now() - start > deadlineMs) {
          throw contractError("unavailable", "snapshot store lock is busy");
        }
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5);
      }
    }
  }

  async load(options: { deadline: Deadline; cancellation: Cancellation }): Promise<VerifiedMaterialBundle | null> {
    options.cancellation.throwIfCancelled();
    return this.readCurrent();
  }

  async compareAndSave(
    expected: SnapshotWatermark | null,
    bundle: VerifiedMaterialBundle,
    options: { deadline: Deadline; cancellation: Cancellation },
  ): Promise<SnapshotWatermark> {
    options.cancellation.throwIfCancelled();
    if (!(bundle instanceof VerifiedMaterialBundle)) {
      throw contractError("invalid_request", "snapshot bundle must be VerifiedMaterialBundle");
    }
    if (expected !== null && !(expected instanceof SnapshotWatermark)) {
      throw contractError("invalid_request", "expected watermark must be SnapshotWatermark or null");
    }
    const binding = new PortBinding(bundle.trustDomain, bundle.serviceId, bundle.workloadId);
    if (!binding.equals(this.binding)) {
      throw contractError("integrity_error", "snapshot bundle binding differs from the configured binding");
    }
    mkdirSync(this.directory, { recursive: true, mode: 0o700 });
    let lockDescriptor: number;
    try {
      lockDescriptor = this.acquireLock(2000, options.cancellation);
    } catch (error) {
      if (error instanceof ContractError) throw error;
      throw contractError("unavailable", "snapshot store lock cannot be created");
    }
    try {
      const current = this.readCurrent();
      if (expected === null) {
        if (current !== null) throw contractError("revision_conflict", "snapshot store already contains a watermark");
      } else if (current === null || !watermarksEqual(current.watermark, expected)) {
        throw contractError("revision_conflict", "snapshot store watermark changed");
      }
      ensureWatermarkNotLower(current?.watermark ?? null, bundle.watermark);
      const temporary = path.join(this.directory, `.snapshot.${randomBytes(8).toString("hex")}.tmp`);
      const payload = JSON.stringify(serializeBundle(bundle));
      const descriptor = openSync(temporary, "wx", 0o600);
      try {
        writeFileSync(descriptor, payload, "utf8");
        fsyncSync(descriptor);
      } finally {
        closeSync(descriptor);
      }
      renameSync(temporary, this.snapshotPath);
      const directoryDescriptor = openSync(this.directory, "r");
      try {
        fsyncSync(directoryDescriptor);
      } finally {
        closeSync(directoryDescriptor);
      }
      return bundle.watermark;
    } finally {
      closeSync(lockDescriptor);
      try {
        unlinkSync(this.lockPath);
      } catch {
        // A stale lock cleanup failure is reported by the next lock attempt.
      }
    }
  }
}

export class NodeHttpTransport implements HttpTransport {
  readonly binding: PortBinding;
  readonly purposes: ReadonlySet<EndpointPurpose> = new Set([
    EndpointPurpose.BOOTSTRAP,
    EndpointPurpose.ATTESTATION,
    EndpointPurpose.SNAPSHOT,
  ]);
  readonly productionBacked = true;

  constructor(binding: PortBinding) {
    this.binding = binding;
  }

  async send(
    request: HttpRequest,
    limits: HttpLimits,
    options: { deadline: Deadline; cancellation: Cancellation },
  ): Promise<HttpResponse> {
    if (!(request instanceof HttpRequest)) throw contractError("invalid_request", "request must be HttpRequest");
    if (!(limits instanceof HttpLimits)) throw contractError("invalid_request", "limits must be HttpLimits");
    if (!this.purposes.has(request.purpose)) throw contractError("invalid_request", "HTTP transport purpose is not allowed");
    options.cancellation.throwIfCancelled();
    if (request.body.length > limits.maxRequestBytes) {
      throw contractError("limit_exceeded", "request body exceeds configured limit");
    }
    let url: URL;
    try {
      url = new URL(request.uri);
    } catch {
      throw contractError("invalid_request", "request URI is invalid");
    }
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      throw contractError("invalid_request", "request URI must use http or https");
    }
    return new Promise<HttpResponse>((resolve, reject) => {
      const started = process.hrtime.bigint();
      const elapsedMs = (): number => Number((process.hrtime.bigint() - started) / 1_000_000n);
      let settled = false;
      const finishError = (error: Error): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        reject(error);
      };
      let connectMs = 0;
      let writeMs = 0;
      let readMs = 0;
      const transport = url.protocol === "https:" ? https : http;
      const requestOptions = {
        method: request.method,
        agent: false,
        headers: Object.fromEntries(request.headers.map(([name, value]) => [name, value])),
      };
      const clientRequest = transport.request(url, requestOptions, (response) => {
        const status = response.statusCode ?? 0;
        if (status >= 300 && status < 400) {
          response.resume();
          finishError(contractError("forbidden", "HTTP redirects are not followed"));
          return;
        }
        const chunks: Buffer[] = [];
        let total = 0;
        let firstByteAt: number | null = null;
        response.on("data", (chunk: Buffer | string) => {
          if (firstByteAt === null) firstByteAt = elapsedMs();
          const buffer = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
          total += buffer.length;
          if (total > limits.maxResponseBytes) {
            clientRequest.destroy();
            finishError(contractError("limit_exceeded", "response body exceeds configured limit"));
            return;
          }
          chunks.push(buffer);
        });
        response.on("end", () => {
          if (settled) return;
          const finishedAt = elapsedMs();
          readMs = firstByteAt === null ? 0 : Math.max(0, finishedAt - firstByteAt);
          const totalMs = Math.max(finishedAt, connectMs + writeMs + readMs);
          const timings = new HttpStageTimings(0, connectMs, writeMs, readMs, totalMs);
          settled = true;
          clearTimeout(timer);
          const headers: [string, string][] = [];
          for (let index = 0; index < response.rawHeaders.length; index += 2) {
            headers.push([response.rawHeaders[index] ?? "", response.rawHeaders[index + 1] ?? ""]);
          }
          try {
            resolve(new HttpResponse(status, headers, new Uint8Array(Buffer.concat(chunks)), timings));
          } catch (error) {
            reject(error);
          }
        });
        response.on("error", () => finishError(contractError("unavailable", "response stream failed")));
      });
      const timer = setTimeout(() => {
        clientRequest.destroy();
        finishError(contractError("timeout", "HTTP request timed out"));
      }, limits.totalMs);
      clientRequest.on("socket", (socket) => {
        if ((socket as { connecting?: boolean }).connecting === false) {
          connectMs = elapsedMs();
        } else {
          socket.once("connect", () => {
            connectMs = elapsedMs();
          });
        }
      });
      clientRequest.on("finish", () => {
        writeMs = Math.max(0, elapsedMs() - connectMs);
      });
      clientRequest.on("error", () => finishError(contractError("unavailable", "HTTP transport call failed")));
      if (request.body.length > 0) clientRequest.write(Buffer.from(request.body));
      clientRequest.end();
    });
  }
}

export class UnconfiguredBootstrapAuthority implements BootstrapAuthority {
  readonly binding: PortBinding;
  readonly productionBacked = true;

  constructor(binding: PortBinding) {
    this.binding = binding;
  }

  async bootstrap(
    _request: BootstrapRequest,
    _options: { deadline: Deadline; cancellation: Cancellation },
  ): Promise<VerifiedBootstrap> {
    throw contractError("unavailable", "Runtime bootstrap is not configured for this slice");
  }

  async refresh(
    _request: BootstrapRequest,
    _options: { deadline: Deadline; cancellation: Cancellation },
  ): Promise<VerifiedBootstrap> {
    throw contractError("unavailable", "Runtime refresh is not configured for this slice");
  }
}

export interface SdkRuntimeBundle {
  readonly config: SdkConfig;
  readonly binding: PortBinding;
  readonly clock: PortalClock;
  readonly keyProvider: ProtectedFileKeyProvider;
  readonly snapshotStore: FileSnapshotStore;
  readonly replayStore: PgReplayStore;
  readonly httpTransport: NodeHttpTransport;
  readonly bootstrapAuthority: UnconfiguredBootstrapAuthority;
  readonly rootPin: BootstrapTrustPin;
  readonly signingKey: SigningKeyBinding;
}

export function buildSdkRuntime(input: {
  readonly profile: PortalProfile;
  readonly serviceId: string;
  readonly workloadId: string;
  readonly workloadIssuer: string;
  readonly workloadKid: string;
  readonly workloadKeyFile: string;
  readonly manifest: LoadedManifest;
  readonly core: CoreEndpointsConfig;
  readonly trustDomain: string;
  readonly rootPinFile: string;
  readonly minTrustRevision: string;
  readonly trustEpoch: string;
  readonly stateDir: string;
  readonly db: PortalDatabase;
  readonly tenantId: string;
}): SdkRuntimeBundle {
  const rootPin = loadBootstrapPinFile(input.rootPinFile);
  if (rootPin.trustDomain !== input.trustDomain) {
    throw contractError("invalid_configuration", "root pin trust_domain differs from the configured trust domain");
  }
  const binding = new PortBinding(input.trustDomain, input.serviceId, input.workloadId);
  const clock = new PortalClock();
  const keyProvider = new ProtectedFileKeyProvider(binding, PORTAL_WORKLOAD_KEY_REF, input.workloadKeyFile);
  const snapshotStore = new FileSnapshotStore(binding, input.stateDir);
  const replayStore = new PgReplayStore(input.db, binding, input.tenantId);
  const httpTransport = new NodeHttpTransport(binding);
  const bootstrapAuthority = new UnconfiguredBootstrapAuthority(binding);
  const config = new SdkConfig({
    serviceId: input.serviceId,
    workloadId: input.workloadId,
    manifestBytes: input.manifest.manifestBytes,
    manifestSourceVersion: input.manifest.manifestRevision,
    coreEndpoints: [
      new CoreEndpoint(EndpointPurpose.BOOTSTRAP, input.core.bootstrapUri),
      new CoreEndpoint(EndpointPurpose.ATTESTATION, input.core.attestationUri),
      new CoreEndpoint(EndpointPurpose.SNAPSHOT, input.core.snapshotUri),
    ],
    requiredCapabilities: new Set(input.manifest.requiredCapabilities),
    requiredKeyPurposes: new Set([KeyPurpose.CONTEXT_ENVELOPE]),
    trustDomain: input.trustDomain,
    rootPin,
    minTrustRevision: BigInt(input.minTrustRevision),
    trustEpoch: BigInt(input.trustEpoch),
    clock,
    keyProvider,
    snapshotStore,
    replayStore,
    httpTransport,
    bootstrapAuthority,
    httpLimits: new HttpLimits(1000, 2000, 2000, 2000, 5000, 1_048_576, 1_048_576),
    limits: new RuntimeLimits({
      bootstrapTimeoutMs: 1000,
      refreshTimeoutMs: 1000,
      refreshIntervalMs: 60_000,
      maxBootstrapAttempts: 1,
      retryBackoffMs: 100,
      maxManifestBytes: 1_048_576,
      maxInFlight: 1,
      maxWaiters: 1,
    }),
  });
  const signingKey = new SigningKeyBinding({
    keyRef: PORTAL_WORKLOAD_KEY_REF,
    kid: input.workloadKid,
    issuer: input.workloadIssuer,
    workloadId: input.workloadId,
    thumbprint: keyProvider.thumbprint,
  });
  return {
    config,
    binding,
    clock,
    keyProvider,
    snapshotStore,
    replayStore,
    httpTransport,
    bootstrapAuthority,
    rootPin,
    signingKey,
  };
}

export { ReplayDisposition };
