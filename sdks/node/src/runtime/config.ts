import { createHash } from "node:crypto";
import { validateManifest } from "@foundation/sdk-core";

import { contractError, isContractError } from "./errors.js";
import { BootstrapTrustPin } from "../trust/pin.js";
import {
  CoreEndpoint, EndpointPurpose, HttpLimits, KeyPurpose, PortBinding,
  isEndpointPurpose, isKeyPurpose,
} from "../ports/contracts.js";
import type { Clock, HttpTransport, KeyProvider, ReplayStore, SnapshotStore } from "../ports/contracts.js";
import type { BootstrapAuthority } from "./core.js";

const ID = /^[a-z][a-z0-9_-]{0,127}$/;
const CAPABILITY = /^urn:omni:capability:(?:[a-z][a-z0-9-]{0,62}(?:\.[a-z][a-z0-9-]{0,62})*|tenant-[a-z][a-z0-9-]{0,55}:[a-z][a-z0-9-]{0,62}(?:\.[a-z][a-z0-9-]{0,62})*):[a-z][a-z0-9-]{0,62}(?:\.[a-z][a-z0-9-]{0,62})*$/;
const MAX_REVISION = (1n << 64n) - 1n;
const TEST_ADAPTERS_TOKEN = Symbol("SdkConfig.forTestsOnly");

function invalid(message: string, code = "invalid_configuration"): never { throw contractError(code, message); }
function positiveInt(value: unknown, label: string, maximum?: number): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value <= 0) invalid(`${label} must be a finite positive integer`);
  if (maximum !== undefined && value > maximum) invalid(`${label} exceeds maximum ${maximum}`);
  return value as number;
}
function nonnegativeRevision(value: unknown, label: string): number | bigint {
  if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0 && BigInt(value) <= MAX_REVISION) return value;
  if (typeof value === "bigint" && value >= 0n && value <= MAX_REVISION) return value;
  invalid(`${label} must be an unsigned 64-bit integer`);
}

export class RuntimeLimits {
  readonly bootstrapTimeoutMs: number; readonly refreshTimeoutMs: number; readonly refreshIntervalMs: number;
  readonly maxBootstrapAttempts: number; readonly retryBackoffMs: number; readonly maxManifestBytes: number;
  readonly maxInFlight: number; readonly maxWaiters: number;

  constructor(init: {
    bootstrapTimeoutMs: number; refreshTimeoutMs: number; refreshIntervalMs: number; maxBootstrapAttempts: number;
    retryBackoffMs: number; maxManifestBytes: number; maxInFlight: number; maxWaiters: number;
  }) {
    this.bootstrapTimeoutMs = positiveInt(init.bootstrapTimeoutMs, "bootstrap_timeout_ms", 3_600_000);
    this.refreshTimeoutMs = positiveInt(init.refreshTimeoutMs, "refresh_timeout_ms", 3_600_000);
    this.refreshIntervalMs = positiveInt(init.refreshIntervalMs, "refresh_interval_ms", 300_000);
    this.maxBootstrapAttempts = positiveInt(init.maxBootstrapAttempts, "max_bootstrap_attempts", 16);
    this.retryBackoffMs = positiveInt(init.retryBackoffMs, "retry_backoff_ms", 60_000);
    this.maxManifestBytes = positiveInt(init.maxManifestBytes, "max_manifest_bytes", 64 * 1024 * 1024);
    this.maxInFlight = positiveInt(init.maxInFlight, "max_in_flight", 10_000);
    this.maxWaiters = positiveInt(init.maxWaiters, "max_waiters", 100_000);
    Object.freeze(this);
  }
}

export interface SdkConfigInit {
  serviceId: string; workloadId: string; manifestBytes: Uint8Array; manifestSourceVersion: string;
  coreEndpoints: readonly CoreEndpoint[]; requiredCapabilities: ReadonlySet<string>; requiredKeyPurposes: ReadonlySet<KeyPurpose>;
  trustDomain: string; rootPin: BootstrapTrustPin; minTrustRevision: number | bigint; trustEpoch: number | bigint;
  clock: Clock; keyProvider: KeyProvider; snapshotStore: SnapshotStore; replayStore: ReplayStore; httpTransport: HttpTransport;
  bootstrapAuthority: BootstrapAuthority; httpLimits: HttpLimits; limits: RuntimeLimits;
}

export class SdkConfig {
  readonly serviceId: string; readonly workloadId: string; readonly manifestBytes: Uint8Array; readonly manifestSourceVersion: string;
  readonly coreEndpoints: readonly CoreEndpoint[];
  declare readonly requiredCapabilities: ReadonlySet<string>;
  declare readonly manifestCapabilities: ReadonlySet<string>;
  readonly requiredKeyPurposes: ReadonlySet<KeyPurpose>;
  readonly trustDomain: string; readonly rootPin: BootstrapTrustPin; readonly minTrustRevision: number | bigint; readonly trustEpoch: number | bigint;
  readonly clock: Clock; readonly keyProvider: KeyProvider; readonly snapshotStore: SnapshotStore; readonly replayStore: ReplayStore;
  readonly httpTransport: HttpTransport; readonly bootstrapAuthority: BootstrapAuthority; readonly httpLimits: HttpLimits; readonly limits: RuntimeLimits;
  private readonly _manifestDigest: string;

  constructor(init: SdkConfigInit) {
    const internalToken = arguments.length > 1 ? arguments[1] : undefined;
    if (arguments.length > 2 || (arguments.length > 1 && internalToken !== TEST_ADAPTERS_TOKEN)) {
      invalid("SdkConfig constructor accepts exactly one public argument");
    }
    const testMode = internalToken === TEST_ADAPTERS_TOKEN;
    for (const [label, value] of [["service_id", init.serviceId], ["workload_id", init.workloadId], ["trust_domain", init.trustDomain]] as const) {
      if (typeof value !== "string" || !ID.test(value)) invalid(`${label} must be a canonical id`);
    }
    nonnegativeRevision(init.minTrustRevision, "min_trust_revision"); nonnegativeRevision(init.trustEpoch, "trust_epoch");
    if (!(init.rootPin instanceof BootstrapTrustPin)) invalid("root_pin must be a complete BootstrapTrustPin");
    if (init.rootPin.trustDomain !== init.trustDomain) invalid("root_pin.trust_domain differs from SdkConfig.trust_domain");
    if (!(init.manifestBytes instanceof Uint8Array) || init.manifestBytes.length === 0) invalid("manifest_bytes must be non-empty bytes");
    if (!(init.limits instanceof RuntimeLimits)) invalid("limits must be RuntimeLimits");
    if (init.manifestBytes.length > init.limits.maxManifestBytes) invalid("manifest_bytes exceed limits.max_manifest_bytes", "limit_exceeded");
    if (typeof init.manifestSourceVersion !== "string" || init.manifestSourceVersion.length === 0) invalid("manifest_source_version must be a non-empty string");
    let manifest: ReturnType<typeof validateManifest>;
    try { manifest = validateManifest(init.manifestBytes); }
    catch (error) { if (isContractError(error)) throw error; throw contractError("invalid_configuration", "Manifest bytes cannot be validated"); }
    if (manifest.value.contract_version !== "1.0") invalid("Manifest contract_version must be 1.0");
    if (manifest.value.manifest_revision !== init.manifestSourceVersion) invalid("manifest_source_version differs from the Manifest manifest_revision");
    if (manifest.value.module_id !== init.serviceId) invalid("SdkConfig.service_id differs from the Manifest module_id");
    if (manifest.value.workload.workload_id !== init.workloadId) invalid("SdkConfig.workload_id differs from the Manifest workload_id");
    if (!(init.requiredCapabilities instanceof Set) || [...init.requiredCapabilities].some((item) => !CAPABILITY.test(item))) invalid("required_capabilities must be a frozenset of canonical capability ids");
    const manifestCapabilities = new Set(manifest.value.required_capabilities);
    const requiredCapabilities = new Set(init.requiredCapabilities);
    if ([...manifestCapabilities].some((cap) => !requiredCapabilities.has(cap))) invalid("SdkConfig.required_capabilities omits capabilities required by the Manifest");
    if (!(init.requiredKeyPurposes instanceof Set) || init.requiredKeyPurposes.size === 0) invalid("required_key_purposes must be a non-empty frozenset");
    if ([...init.requiredKeyPurposes].some((item) => !isKeyPurpose(item))) invalid("required_key_purposes must contain only restricted KeyPurpose values");

    if (!Array.isArray(init.coreEndpoints) || init.coreEndpoints.length === 0) invalid("core_endpoints must be a non-empty tuple of CoreEndpoint");
    const seenPurposes = new Set<EndpointPurpose>();
    for (const endpoint of init.coreEndpoints) {
      if (!(endpoint instanceof CoreEndpoint)) invalid("core_endpoints entries must be CoreEndpoint");
      if (seenPurposes.has(endpoint.purpose)) invalid("core_endpoints contains a duplicate purpose");
      seenPurposes.add(endpoint.purpose);
      validateEndpointUri(endpoint.uri, testMode);
    }
    const requiredPurposes = new Set([EndpointPurpose.BOOTSTRAP, EndpointPurpose.ATTESTATION, EndpointPurpose.SNAPSHOT]);
    if (seenPurposes.size !== requiredPurposes.size || [...seenPurposes].some((p) => !requiredPurposes.has(p))) invalid("core_endpoints must declare exactly bootstrap, attestation and snapshot");
    if (!(init.httpLimits instanceof HttpLimits)) invalid("http_limits must be HttpLimits");

    this.serviceId = init.serviceId; this.workloadId = init.workloadId; this.manifestBytes = init.manifestBytes;
    this.manifestSourceVersion = init.manifestSourceVersion; this.coreEndpoints = init.coreEndpoints;
    this.requiredKeyPurposes = new Set(init.requiredKeyPurposes);
    this.trustDomain = init.trustDomain; this.rootPin = init.rootPin; this.minTrustRevision = nonnegativeRevision(init.minTrustRevision, "min_trust_revision");
    this.trustEpoch = nonnegativeRevision(init.trustEpoch, "trust_epoch"); this.clock = init.clock; this.keyProvider = init.keyProvider;
    this.snapshotStore = init.snapshotStore; this.replayStore = init.replayStore; this.httpTransport = init.httpTransport;
    this.bootstrapAuthority = init.bootstrapAuthority; this.httpLimits = init.httpLimits; this.limits = init.limits;
    this._manifestDigest = manifest.digest;
    Object.defineProperty(this, "requiredCapabilities", { enumerable: true, get: () => new Set(requiredCapabilities) });
    Object.defineProperty(this, "manifestCapabilities", { enumerable: false, get: () => new Set(manifestCapabilities) });
    this._validatePorts(new PortBinding(this.trustDomain, this.serviceId, this.workloadId), seenPurposes, !testMode);
    Object.freeze(this);
  }

  static forTestsOnly(init: SdkConfigInit): SdkConfig {
    if (Object.prototype.hasOwnProperty.call(init as object, "allowTestAdapters") || Object.prototype.hasOwnProperty.call(init as object, "_allowTestAdapters")) invalid("for_tests_only owns its adapter-mode marker");
    return Reflect.construct(SdkConfig, [init, TEST_ADAPTERS_TOKEN]) as SdkConfig;
  }

  get manifestDigest(): string { return this._manifestDigest; }
  get manifestRawDigest(): string { return "sha256:" + createHash("sha256").update(this.manifestBytes).digest("hex"); }

  binding(): PortBinding { return new PortBinding(this.trustDomain, this.serviceId, this.workloadId); }

  private _validatePorts(expected: PortBinding, endpointPurposes: Set<EndpointPurpose>, production: boolean): void {
    this.checkPort("clock", this.clock as unknown, ["wallTime", "monotonic"]);
    this.checkPort("key_provider", this.keyProvider as unknown, ["sign", "publicMetadata"]);
    this.checkPort("snapshot_store", this.snapshotStore as unknown, ["load", "compareAndSave"]);
    this.checkPort("replay_store", this.replayStore as unknown, ["consume"]);
    this.checkPort("http_transport", this.httpTransport as unknown, ["send"]);
    this.checkPort("bootstrap_authority", this.bootstrapAuthority as unknown, ["bootstrap", "refresh"]);

    const bound: [string, { binding?: unknown }][] = [
      ["key_provider", this.keyProvider], ["snapshot_store", this.snapshotStore], ["replay_store", this.replayStore],
      ["http_transport", this.httpTransport], ["bootstrap_authority", this.bootstrapAuthority],
    ];
    for (const [label, port] of bound) {
      const binding = port?.binding;
      if (!(binding instanceof PortBinding) || !binding.equals(expected)) invalid(`${label}.binding differs from the configured trust/service/workload identity`);
    }

    const keyPurposes = this.keyProvider?.purposes;
    if (!(keyPurposes instanceof Set) || keyPurposes.size === 0 || [...keyPurposes].some((item) => !isKeyPurpose(item))) invalid("key_provider.purposes must contain only restricted KeyPurpose values");
    if ([...this.requiredKeyPurposes].some((purpose) => !keyPurposes.has(purpose))) invalid("key_provider does not support every configured signing purpose");
    const transportPurposes = this.httpTransport?.purposes;
    if (!(transportPurposes instanceof Set) || [...transportPurposes].some((item) => !isEndpointPurpose(item))) invalid("http_transport.purposes must be EndpointPurpose values");
    if ([...endpointPurposes].some((purpose) => !transportPurposes.has(purpose))) invalid("http_transport purpose does not match configured Core endpoints");

    const productionFlags: [string, unknown][] = [
      ["key_provider.production_backed", this.keyProvider?.productionBacked],
      ["snapshot_store.production_backed", this.snapshotStore?.productionBacked],
      ["replay_store.production_backed", this.replayStore?.productionBacked],
      ["http_transport.production_backed", this.httpTransport?.productionBacked],
      ["bootstrap_authority.production_backed", this.bootstrapAuthority?.productionBacked],
    ];
    for (const [label, value] of productionFlags) {
      if (typeof value !== "boolean") invalid(`${label} must be boolean`);
      if (production && !value) invalid(`${label} rejects a non-production port in production configuration`);
    }
    const flags: [string, unknown][] = [
      ["snapshot_store.persistent", this.snapshotStore?.persistent],
      ["snapshot_store.atomic_compare_and_save", this.snapshotStore?.atomicCompareAndSave],
      ["replay_store.persistent_cross_instance", this.replayStore?.persistentCrossInstance],
      ["replay_store.atomic", this.replayStore?.atomic],
    ];
    for (const [label, value] of flags) {
      if (typeof value !== "boolean") invalid(`${label} must be boolean`);
      if (production && !value) invalid(`${label} is required for production configuration`);
    }
  }

  private checkPort(label: string, port: unknown, methods: string[]): void {
    if (port === null || port === undefined) invalid(`missing required port or methods: ${label}`);
    for (const method of methods) {
      if (typeof (port as Record<string, unknown>)[method] !== "function") invalid(`missing required port or methods: ${label}`);
    }
  }
}

function validateEndpointUri(uri: string, testMode: boolean): void {
  if (typeof uri !== "string" || uri.length === 0 || uri.length > 2048 || /[\x00-\x20]/.test(uri)) invalid("Core endpoint URI must be a bounded absolute URI");
  let parsed: URL;
  try { parsed = new URL(uri); } catch { invalid("Core endpoint URI must be a bounded absolute URI"); }
  const allowed = testMode ? new Set(["https:", "http:"]) : new Set(["https:"]);
  if (!allowed.has(parsed.protocol)) invalid("Core endpoint URI must use HTTPS outside tests");
  if (!parsed.hostname || parsed.username !== "" || parsed.password !== "" || parsed.hash !== "") invalid("Core endpoint URI must carry only a host, optional port and path/query");
}
