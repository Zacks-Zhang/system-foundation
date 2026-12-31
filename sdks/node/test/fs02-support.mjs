// Shared FS-02 test support: real Ed25519/RSA keys, KeyProvider, loopback JWKS
// HTTP server, file-backed cross-process test ReplayStore and fixture loaders.
// Everything here is test-only material; no private key is written to disk.
import { createHash, generateKeyPairSync, sign as cryptoSign } from "node:crypto";
import { closeSync, mkdirSync, openSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  authorizationScopeDigest,
  canonicalize,
  executionContextDigest,
  principalContextMaterial,
  signActorAssertion,
  trustRootDigest,
  validateBootstrapPin,
  validateTrustBundle,
} from "@foundation/sdk-core";

import {
  ActorAssertionCredential,
  ActorAssertionExpectation,
  ContractError,
  CoreEndpoint,
  EndpointPurpose,
  HttpLimits,
  IdentityVerifier,
  KeyMetadata,
  KeyPurpose,
  PortBinding,
  ReplayDisposition,
  RuntimeLimits,
  SdkConfig,
  Signature,
  TrustBundleMaterial,
  VerifiedContextMaterial,
  publicKeyThumbprint,
} from "../dist/index.js";
import {
  MANIFEST,
  MANIFEST_BYTES,
  REQUIRED_CAPABILITIES,
  TRUST_DOMAIN,
  SERVICE_ID,
  WORKLOAD_ID,
  ROOT_PIN,
  FakeSnapshotStore,
  FakeReplayStore,
  FakeHttpTransport,
  FakeAuthority,
} from "./support.mjs";

export { TRUST_DOMAIN, SERVICE_ID, WORKLOAD_ID } from "./support.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
void here;
function readJsonFile(url) {
  return JSON.parse(readFileSync(url, "utf8"));
}
export const CORE_FIXTURES = readJsonFile(new URL("./fixtures/fs02/core-fixtures.json", import.meta.url));
export const OIDC_FIXTURE = readJsonFile(new URL("./fixtures/fs02/oidc-rs256-fixture.json", import.meta.url));
export const CONTEXT_VECTORS = readJsonFile(new URL("../../../contract/generated/vectors/context-envelope.json", import.meta.url));
export const IDENTITY_VECTORS = readJsonFile(new URL("../../../contract/generated/vectors/identity-context.json", import.meta.url));
const CONTEXT_VECTOR_BY_ID = new Map(CONTEXT_VECTORS.vectors.map((vector) => [vector.vector_id, vector]));
const IDENTITY_VECTOR_BY_ID = new Map(IDENTITY_VECTORS.vectors.map((vector) => [vector.vector_id, vector]));
export function contextVector(id) {
  const vector = CONTEXT_VECTOR_BY_ID.get(id);
  if (vector === undefined) throw new Error(`missing context vector ${id}`);
  return structuredClone(vector);
}
export function identityVector(id) {
  const vector = IDENTITY_VECTOR_BY_ID.get(id);
  if (vector === undefined) throw new Error(`missing identity vector ${id}`);
  return structuredClone(vector);
}

export const TEST_NOW = new Date("2026-01-01T00:00:10.000Z");
export const ACTOR_ISSUER = "https://issuer.actor.example.test";
export const WORKLOAD_ISSUER = "https://workload-issuer.example.test";
export const ACTOR_AUDIENCE = "https://api.example.test/foundation";
export const ACTOR_NEXT_AUDIENCE = "https://api.example.test/next";
export const WORKLOAD_AUDIENCE = "https://foundation.example.test";
export const WORKLOAD_NEXT_AUDIENCE = "https://next.example.test";
export const OIDC_ISSUER = OIDC_FIXTURE.issuer;
export const OIDC_JWKS_URL = OIDC_FIXTURE.jwks_url;
export const KEY_WINDOW = Object.freeze({
  notBefore: "2026-01-01T00:00:00.000Z",
  validUntil: "2026-01-02T00:00:00.000Z",
});
export const TRACEPARENT = "00-11111111111111111111111111111111-2222222222222222-01";

export class TimeoutError extends Error {
  constructor(message = "operation timed out") {
    super(message);
    this.name = "TimeoutError";
  }
}

export function b64url(value) {
  return Buffer.from(value).toString("base64url");
}

export function domainDigest(domain, value) {
  const domainBytes = Buffer.from(domain, "utf8");
  const canonical = Buffer.from(canonicalize(value));
  return "sha256:" + createHash("sha256")
    .update(Buffer.concat([domainBytes, Buffer.from([0]), canonical]))
    .digest("hex");
}

export function rsaThumbprint(jwk) {
  return createHash("sha256").update(canonicalize({ e: jwk.e, kty: "RSA", n: jwk.n })).digest("base64url");
}

export function ed25519Key(kid) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const publicJwk = publicKey.export({ format: "jwk" });
  const privateJwk = privateKey.export({ format: "jwk" });
  const jwk = { kty: "OKP", crv: "Ed25519", x: publicJwk.x };
  return {
    kid,
    publicJwk: jwk,
    privateJwk: { kty: "OKP", crv: "Ed25519", x: publicJwk.x, d: privateJwk.d },
    privateKey,
    thumbprint: publicKeyThumbprint(jwk),
  };
}

export function rsa2048Key(kid) {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048, publicExponent: 65537 });
  const jwk = publicKey.export({ format: "jwk" });
  const publicJwk = { kty: "RSA", n: jwk.n, e: jwk.e };
  return { kid, publicJwk, privateKey, thumbprint: rsaThumbprint(publicJwk) };
}

export function signRs256Jwt(key, claims, header = {}) {
  const headerSegment = b64url(JSON.stringify({ alg: "RS256", typ: "JWT", kid: key.kid, ...header }));
  const payloadSegment = b64url(Buffer.from(JSON.stringify(claims), "utf8"));
  const signature = cryptoSign("sha256", Buffer.from(`${headerSegment}.${payloadSegment}`, "ascii"), key.privateKey);
  return `${headerSegment}.${payloadSegment}.${b64url(signature)}`;
}

function compactJwsEd25519(privateKey, header, payloadBytes) {
  const headerSegment = b64url(canonicalize(header));
  const payloadSegment = b64url(payloadBytes);
  const signature = cryptoSign(null, Buffer.from(`${headerSegment}.${payloadSegment}`, "ascii"), privateKey);
  return `${headerSegment}.${payloadSegment}.${b64url(signature)}`;
}

export function keyDescriptor(key, { issuer, usages, state = "ACTIVE", kid, rootId = "root_fs02", notBefore = KEY_WINDOW.notBefore, validUntil = KEY_WINDOW.validUntil, revision = "1" }) {
  return {
    kid: kid ?? key.kid,
    root_id: rootId,
    issuer,
    usages: [...usages],
    public_key_jwk: key.publicJwk,
    not_before: notBefore,
    valid_until: validUntil,
    state,
    key_revision: revision,
  };
}

export function issuerTrustDescriptor({
  issuer,
  allowedUsages,
  allowedActorKinds,
  audiences,
  state = "ACTIVE",
  notBefore = KEY_WINDOW.notBefore,
  validUntil = KEY_WINDOW.validUntil,
}) {
  return {
    issuer,
    allowed_usages: [...allowedUsages],
    allowed_actor_kinds: [...allowedActorKinds],
    audiences: [...audiences],
    state,
    not_before: notBefore,
    valid_until: validUntil,
  };
}

/**
 * Builds and really signs an Ed25519 TrustBundle. `contentKey` must also appear
 * among `keys` with CONTENT usage; the private half signs the canonical body.
 */
export function buildTrustBundle({
  contentKey,
  keys,
  issuerTrusts,
  roots,
  trustDomain = "trust_fs02",
  trustRevision = "13",
  issuedAt = "2026-01-01T00:00:00.000Z",
  notBefore = "2026-01-01T00:00:00.000Z",
  validUntil = "2026-01-01T01:00:00.000Z",
  maxStaleMs = 300000,
  trustScope = "GLOBAL",
  tenantId = null,
}) {
  const rootRecords = roots.map((root) => {
    const usages = [...root.usages];
    const payload = { trust_domain: trustDomain, root_id: root.rootId, usages, public_key_jwk: root.publicJwk };
    return {
      root_id: root.rootId,
      root_revision: root.revision ?? "3",
      root_digest: trustRootDigest(payload),
      usages,
      public_key_jwk: root.publicJwk,
      not_before: root.notBefore ?? KEY_WINDOW.notBefore,
      valid_until: root.validUntil ?? KEY_WINDOW.validUntil,
      state: root.state ?? "ACTIVE",
    };
  });
  const body = {
    schema: "omni.foundation.trust-bundle.v1",
    contract_version: "1.0",
    trust_domain: trustDomain,
    trust_scope: trustScope,
    tenant_id: tenantId,
    trust_revision: trustRevision,
    issued_at: issuedAt,
    not_before: notBefore,
    valid_until: validUntil,
    max_stale_ms: maxStaleMs,
    roots: rootRecords,
    root_rotation_proofs: [],
    keys,
    issuer_trusts: issuerTrusts,
  };
  const contentDigest = domainDigest("omni.foundation.trust-bundle.v1", body);
  const header = {
    alg: "EdDSA",
    contract_version: "1.0",
    digest_domain: "omni.foundation.trust-bundle.v1",
    kid: contentKey.kid,
    typ: "omni-trust-bundle+jws",
  };
  const signature = compactJwsEd25519(contentKey.privateKey, header, canonicalize(body));
  const bundle = { ...body, content_digest: contentDigest, content_signatures: [signature] };
  return { bundle, rootRecords };
}

export function trustPinFor(bundle, rootKey) {
  const root = bundle.roots[0];
  return {
    trust_domain: bundle.trust_domain,
    root_id: root.root_id,
    min_root_revision: root.root_revision,
    root_digest: root.root_digest,
    public_key_jwk: rootKey.publicJwk,
    public_key_thumbprint: rootKey.thumbprint,
  };
}

/**
 * Default runtime FS-02 trust fixture: content/actor/workload Ed25519 keys with
 * private halves in memory, a real signed TrustBundle and ActorAssertion.
 */
export function buildRuntimeFs02({
  workloadPublicJwk,
  workloadKid = "workload-key-runtime",
  windows = {},
} = {}) {
  const notBefore = windows.notBefore ?? KEY_WINDOW.notBefore;
  const validUntil = windows.validUntil ?? KEY_WINDOW.validUntil;
  const bundleIssuedAt = windows.issuedAt ?? "2026-01-01T00:00:00.000Z";
  const bundleNotBefore = windows.bundleNotBefore ?? "2026-01-01T00:00:00.000Z";
  const bundleValidUntil = windows.bundleValidUntil ?? "2026-01-01T01:00:00.000Z";
  const effectiveNow = windows.effectiveNow ?? TEST_NOW;
  const rootKey = ed25519Key("root-key-runtime");
  const contentKey = ed25519Key("content-key-runtime");
  const actorKey = ed25519Key("actor-key-runtime");
  const workloadKey = workloadPublicJwk === undefined
    ? ed25519Key(workloadKid)
    : { kid: workloadKid, publicJwk: workloadPublicJwk, privateKey: null, privateJwk: null, thumbprint: publicKeyThumbprint(workloadPublicJwk) };
  const keyWindow = { notBefore, validUntil };
  const keys = [
    keyDescriptor(contentKey, { issuer: "https://trust.example.test", usages: ["CONTENT"], ...keyWindow }),
    keyDescriptor(actorKey, { issuer: ACTOR_ISSUER, usages: ["ACTOR"], ...keyWindow }),
    keyDescriptor(workloadKey, { issuer: WORKLOAD_ISSUER, usages: ["WORKLOAD"], ...keyWindow }),
  ];
  const issuerTrusts = [
    issuerTrustDescriptor({ issuer: ACTOR_ISSUER, allowedUsages: ["ACTOR_ASSERTION"], allowedActorKinds: ["END_USER"], audiences: [ACTOR_AUDIENCE, ACTOR_NEXT_AUDIENCE], notBefore, validUntil }),
    issuerTrustDescriptor({ issuer: WORKLOAD_ISSUER, allowedUsages: ["WORKLOAD_ENVELOPE"], allowedActorKinds: ["CALLER_ONLY", "END_USER"], audiences: [WORKLOAD_AUDIENCE, WORKLOAD_NEXT_AUDIENCE], notBefore, validUntil }),
  ];
  const { bundle } = buildTrustBundle({
    contentKey,
    keys,
    issuerTrusts,
    roots: [{ rootId: "root_fs02", revision: "3", usages: ["CONTENT", "ACTOR", "WORKLOAD"], publicJwk: rootKey.publicJwk, notBefore, validUntil }],
    issuedAt: bundleIssuedAt,
    notBefore: bundleNotBefore,
    validUntil: bundleValidUntil,
  });
  validateTrustBundle(bundle, { effectiveNow });
  const pin = trustPinFor(bundle, rootKey);
  validateBootstrapPin(pin, { trustBundle: bundle, effectiveNow });
  return { rootKey, contentKey, actorKey, workloadKey, keys, issuerTrusts, bundle, pin };
}

export function defaultActorAssertionBody(overrides = {}) {
  const base = structuredClone(CORE_FIXTURES.actor_assertion.signed_assertion);
  delete base.signatures;
  const body = {
    ...base,
    issuer: ACTOR_ISSUER,
    audience: [ACTOR_AUDIENCE],
    ...overrides,
  };
  return body;
}

export function signAssertionWith(actorKey, body) {
  return signActorAssertion(body, {
    privateKeyJwk: actorKey.privateJwk,
    kid: actorKey.kid,
    typ: "omni-foundation-actor-assertion+jws",
  });
}

export function unsignedSignatureStub() {
  return "eyJhbGciOiJFZERTQSJ9.e30.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
}

/** Builds a valid CALLER_ONLY ActorContext from a caller-only principal. */
export function callerOnlyActorContext(principal, { identityRevision = "11", identityEpoch = "2", extensions = {} } = {}) {
  const principalDigest = principalContextMaterial(principal).digest;
  const execution = {
    schema: "omni.foundation.execution-context.v1",
    contract_version: "1.0",
    principal_digest: principalDigest,
    session: null,
    delegation: null,
    assertion_reference: null,
    identity_revision: identityRevision,
    identity_epoch: identityEpoch,
    extensions,
  };
  return {
    schema: "omni.foundation.actor-context.v1",
    contract_version: "1.0",
    principal: structuredClone(principal),
    execution,
    principal_digest: principalDigest,
    execution_context_digest: executionContextDigest(execution),
  };
}

export function manualClock(start = TEST_NOW) {
  return new ManualClock(start);
}

export class ManualClock {
  constructor(start = TEST_NOW) {
    this.wall = new Date(start.getTime());
    this.mono = 10_000_000_000n;
  }
  wallTime() {
    return new Date(this.wall.getTime());
  }
  monotonic() {
    return this.mono;
  }
  advance(ms) {
    this.wall = new Date(this.wall.getTime() + ms);
    this.mono += BigInt(ms) * 1_000_000n;
  }
  wallBack(ms) {
    this.wall = new Date(this.wall.getTime() - ms);
  }
  monotonicBack(ms) {
    this.mono -= BigInt(ms) * 1_000_000n;
  }
}

export class TestKeyProvider {
  constructor(binding, keys, { purposes = new Set([KeyPurpose.CONTEXT_ENVELOPE]), productionBacked = false } = {}) {
    this.binding = binding;
    this.purposes = purposes;
    this.productionBacked = productionBacked;
    this.keys = new Map(keys.map((key) => [key.keyRef, key]));
    this.signCalls = [];
    this.metadataCalls = 0;
    this.failNextSign = null;
    this.failNextMetadata = null;
    this.signOverride = null;
    this.metadataOverride = null;
  }
  async sign(keyRef, payload, purpose, options) {
    this.signCalls.push({ keyRef, purpose, bytes: payload.length });
    if (this.failNextSign) {
      const failure = this.failNextSign;
      this.failNextSign = null;
      throw failure;
    }
    if (options?.cancellation?.cancelled) throw new ContractError("cancelled", "operation cancelled");
    if (this.signOverride) return this.signOverride(keyRef, payload, purpose, options);
    const key = this.keys.get(keyRef);
    if (key === undefined) throw new Error("unknown key ref");
    const signature = cryptoSign(null, Buffer.from(payload), key.privateKey);
    return new Signature(keyRef, purpose, "EdDSA", new Uint8Array(signature));
  }
  async publicMetadata(keyRef, options) {
    this.metadataCalls += 1;
    if (this.failNextMetadata) {
      const failure = this.failNextMetadata;
      this.failNextMetadata = null;
      throw failure;
    }
    if (options?.cancellation?.cancelled) throw new ContractError("cancelled", "operation cancelled");
    if (this.metadataOverride) return this.metadataOverride(keyRef, options);
    const key = this.keys.get(keyRef);
    if (key === undefined) throw new Error("unknown key ref");
    return new KeyMetadata(keyRef, key.publicJwk, key.thumbprint, this.purposes);
  }
}

export function keyRefFor(key, keyRef) {
  return { keyRef, privateKey: key.privateKey, publicJwk: key.publicJwk, thumbprint: key.thumbprint, kid: key.kid };
}

export class StaticMaterialSource {
  constructor(material) {
    this.material = material;
    this.calls = 0;
    this.error = null;
  }
  currentMaterial() {
    this.calls += 1;
    if (this.error) throw this.error;
    return this.material;
  }
}

export function buildTestSdkConfig({ clock, keyProvider, requiredKeyPurposes = new Set([KeyPurpose.CONTEXT_ENVELOPE]) }) {
  const binding = new PortBinding(TRUST_DOMAIN, SERVICE_ID, WORKLOAD_ID);
  const snapshotStore = new FakeSnapshotStore(binding);
  const replayStore = new FakeReplayStore(binding);
  const httpTransport = new FakeHttpTransport(binding);
  const authority = new FakeAuthority({ clock, binding, pin: ROOT_PIN });
  return SdkConfig.forTestsOnly({
    serviceId: SERVICE_ID,
    workloadId: WORKLOAD_ID,
    manifestBytes: MANIFEST_BYTES,
    manifestSourceVersion: MANIFEST.manifest_revision,
    coreEndpoints: [
      new CoreEndpoint(EndpointPurpose.BOOTSTRAP, "https://core.example.test/bootstrap"),
      new CoreEndpoint(EndpointPurpose.ATTESTATION, "https://core.example.test/attest"),
      new CoreEndpoint(EndpointPurpose.SNAPSHOT, "https://core.example.test/snapshot"),
    ],
    requiredCapabilities: REQUIRED_CAPABILITIES,
    requiredKeyPurposes: new Set(requiredKeyPurposes),
    trustDomain: TRUST_DOMAIN,
    rootPin: ROOT_PIN,
    minTrustRevision: 1,
    trustEpoch: 4,
    clock,
    keyProvider,
    snapshotStore,
    replayStore,
    httpTransport,
    bootstrapAuthority: authority,
    httpLimits: new HttpLimits(50, 100, 100, 100, 300, 1_000_000, 1_000_000),
    limits: new RuntimeLimits({
      bootstrapTimeoutMs: 1_000,
      refreshTimeoutMs: 1_000,
      refreshIntervalMs: 60_000,
      maxBootstrapAttempts: 2,
      retryBackoffMs: 1,
      maxManifestBytes: 1_000_000,
      maxInFlight: 2,
      maxWaiters: 4,
    }),
  });
}

export class StaticJwksFetcher {
  constructor(response) {
    this.response = response;
    this.calls = [];
    this.failNext = null;
    this.gate = null;
  }
  async fetch(jwksUrl, limits, options) {
    this.calls.push({ jwksUrl, limits, deadline: options.deadline });
    if (this.gate) await this.gate;
    if (options.cancellation.cancelled) throw new ContractError("cancelled", "operation cancelled");
    if (this.failNext) {
      const failure = this.failNext;
      this.failNext = null;
      throw failure;
    }
    return typeof this.response === "function" ? this.response(jwksUrl, limits, options) : this.response;
  }
}

export class LoopbackJwksServer {
  constructor() {
    this.status = 200;
    this.contentType = "application/json";
    this.document = { keys: [] };
    this.delayMs = 0;
    this.redirectTo = null;
    this.extraHeaders = {};
    this.requests = 0;
    this.server = null;
    this.url = null;
  }
  async start() {
    this.server = http.createServer((request, response) => {
      this.requests += 1;
      const respond = () => {
        if (this.redirectTo !== null && request.url === "/jwks") {
          response.writeHead(302, { location: this.redirectTo });
          response.end();
          return;
        }
        const body = typeof this.document === "string" ? this.document : JSON.stringify(this.document);
        response.writeHead(this.status, {
          "content-type": this.contentType,
          "content-length": String(Buffer.byteLength(body)),
          ...this.extraHeaders,
        });
        response.end(body);
      };
      if (this.delayMs > 0) setTimeout(respond, this.delayMs);
      else respond();
    });
    await new Promise((resolve) => this.server.listen(0, "127.0.0.1", resolve));
    const { port } = this.server.address();
    this.url = `http://127.0.0.1:${port}/jwks`;
    return this;
  }
  async close() {
    if (this.server === null) return;
    await new Promise((resolve) => this.server.close(resolve));
    this.server = null;
  }
}

export class LoopbackJwksFetcher {
  constructor() {
    this.fetchCalls = 0;
    this.forcedError = null;
    this.gate = null;
  }
  async fetch(jwksUrl, limits, options) {
    this.fetchCalls += 1;
    if (this.forcedError) {
      const failure = this.forcedError;
      this.forcedError = null;
      throw failure;
    }
    if (this.gate) await this.gate;
    options.cancellation.throwIfCancelled();
    let response;
    try {
      response = await fetch(jwksUrl, {
        redirect: "follow",
        signal: AbortSignal.timeout(limits.timeoutMs),
        headers: { accept: "application/json" },
      });
    } catch (error) {
      if (error && (error.name === "TimeoutError" || error.name === "AbortError")) {
        const timeout = new Error("loopback JWKS request timed out");
        timeout.name = "TimeoutError";
        throw timeout;
      }
      throw error;
    }
    const declared = response.headers.get("content-length");
    if (declared !== null) {
      const length = Number.parseInt(declared, 10);
      if (!Number.isFinite(length)) throw new ContractError("integrity_error", "invalid Content-Length");
      if (length > limits.maxJwksBytes) throw new ContractError("limit_exceeded", "Content-Length exceeds the JWKS limit");
    }
    const body = new Uint8Array(await response.arrayBuffer());
    return {
      status: response.status,
      contentType: response.headers.get("content-type") ?? "",
      body,
      finalUrl: response.url || jwksUrl,
    };
  }
}

export class FileReplayStore {
  constructor(binding, directory, options = {}) {
    this.binding = binding;
    this.productionBacked = options.productionBacked ?? false;
    this.persistentCrossInstance = true;
    this.atomic = true;
    this.test_only = true;
    this.production_backed = false;
    this.directory = directory;
    mkdirSync(directory, { recursive: true });
    this.calls = 0;
    this.history = [];
  }
  filePath(namespace, key) {
    const digest = createHash("sha256").update(`${namespace}\u0000${key}`).digest("hex");
    return path.join(this.directory, `${digest}.json`);
  }
  async consume(namespace, key, bindingDigest, ttlMs, options) {
    this.calls += 1;
    this.history.push({ namespace, key, bindingDigest, ttlMs });
    if (options?.cancellation?.cancelled) throw new ContractError("cancelled", "operation cancelled");
    const file = this.filePath(namespace, key);
    const payload = JSON.stringify({
      namespace,
      key,
      binding_digest: bindingDigest,
      ttl_ms: ttlMs,
      created_at_ms: Date.now(),
    });
    for (let attempt = 0; attempt < 8; attempt += 1) {
      try {
        const descriptor = openSync(file, "wx", 0o600);
        try {
          writeFileSync(descriptor, payload);
        } finally {
          closeSync(descriptor);
        }
        return ReplayDisposition.NEW;
      } catch (error) {
        if (error.code !== "EEXIST") throw error;
      }
      let existing;
      try {
        existing = JSON.parse(readFileSync(file, "utf8"));
      } catch {
        try {
          unlinkSync(file);
        } catch { /* another instance may have removed it */ }
        continue;
      }
      if (!Number.isFinite(existing.created_at_ms) || Date.now() > existing.created_at_ms + existing.ttl_ms) {
        try {
          unlinkSync(file);
        } catch { /* treated as consumed by another instance */ }
        continue;
      }
      return existing.binding_digest === bindingDigest ? ReplayDisposition.REPLAY : ReplayDisposition.CONFLICT;
    }
    throw new Error("file replay store contention");
  }
}

export class FaultingReplayStore {
  constructor(inner) {
    this.inner = inner;
    this.binding = inner.binding;
    this.productionBacked = false;
    this.persistentCrossInstance = true;
    this.atomic = true;
    this.behavior = null;
    this.calls = 0;
  }
  async consume(namespace, key, bindingDigest, ttlMs, options) {
    this.calls += 1;
    if (typeof this.behavior === "function") return this.behavior(this.inner, namespace, key, bindingDigest, ttlMs, options);
    if (this.behavior === "error") throw new Error("replay store down");
    if (this.behavior === "timeout") throw new TimeoutError("replay store timed out");
    if (this.behavior === "unavailable") throw new ContractError("unavailable", "replay store unavailable");
    if (this.behavior === "cancelled") throw new ContractError("cancelled", "operation cancelled");
    return this.inner.consume(namespace, key, bindingDigest, ttlMs, options);
  }
}

export function expectContractError(action, expectedCode) {
  try {
    action();
  } catch (error) {
    if (error instanceof ContractError || (error && typeof error.error_code === "string")) {
      if (error.error_code !== expectedCode) {
        throw new Error(`expected ${expectedCode}, got ${error.error_code}: ${error.message}`);
      }
      return error;
    }
    throw error;
  }
  throw new Error(`expected ContractError(${expectedCode}) but no error was thrown`);
}

export async function expectContractErrorAsync(action, expectedCode) {
  try {
    await action();
  } catch (error) {
    if (error instanceof ContractError || (error && typeof error.error_code === "string")) {
      if (error.error_code !== expectedCode) {
        throw new Error(`expected ${expectedCode}, got ${error.error_code}: ${error.message}`);
      }
      return error;
    }
    throw error;
  }
  throw new Error(`expected ContractError(${expectedCode}) but no error was thrown`);
}

export function mappingFromPrincipal(principal, overrides = {}) {
  return {
    principal: structuredClone(principal),
    principalDigest: principalContextMaterial(principal).digest,
    identityRevision: "11",
    identityEpoch: "2",
    ...overrides,
  };
}

export class StaticMappingSource {
  constructor(mapping) {
    this.mapping = mapping;
    this.calls = [];
    this.error = null;
    this.gate = null;
  }
  async resolveMapping(verifiedExternal, expectation, options) {
    this.calls.push({ verifiedExternal, expectation });
    if (this.gate) await this.gate;
    if (options.cancellation.cancelled) throw new ContractError("cancelled", "operation cancelled");
    if (this.error) throw this.error;
    const value = typeof this.mapping === "function" ? this.mapping(verifiedExternal, expectation) : this.mapping;
    return structuredClone(value);
  }
}

export function decodeJwsPayload(jws) {
  return JSON.parse(Buffer.from(jws.split(".")[1], "base64url").toString("utf8"));
}

export function vectorAcceptInput() {
  return contextVector("context.envelope.accept").input;
}

export function vectorAcceptPayload() {
  return decodeJwsPayload(contextVector("context.envelope.accept").input.jws);
}

/**
 * Verifies the frozen context.envelope.accept JWS with a real TrustBundle
 * carrying the frozen test-only vector public key (no private key needed).
 * The frozen vector uses 2024 timestamps, so this trust material is built for
 * the vector's own effective_now window.
 */
export function frozenVectorTrustMaterial() {
  const input = vectorAcceptInput();
  const trust = buildRuntimeFs02({
    workloadPublicJwk: { kty: "OKP", crv: "Ed25519", x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" },
    workloadKid: "context-envelope-test1",
    windows: {
      issuedAt: "2024-01-01T00:00:00.000Z",
      bundleNotBefore: "2024-01-01T00:00:00.000Z",
      bundleValidUntil: "2024-01-01T01:00:00.000Z",
      notBefore: "2024-01-01T00:00:00.000Z",
      validUntil: "2024-01-02T00:00:00.000Z",
      effectiveNow: new Date(input.effective_now),
    },
  });
  const material = materialFromTrust(trust);
  return { input, trust, material, effectiveNow: new Date(input.effective_now) };
}

export function materialFromTrust(trust, overrides = {}) {
  const input = vectorAcceptInput();
  return new VerifiedContextMaterial({
    trustBundle: trust.bundle,
    effectiveAction: input.effective_action,
    resourceDescriptor: input.resource_descriptor,
    declaredFields: input.declared_fields,
    policyRevision: "12",
    trustRevision: "13",
    expectedResourceInstanceDigest: input.expected_resource_instance_digest,
    ...overrides,
  });
}

export function scopeOptionsFor(material) {
  return {
    effectiveAction: material.effectiveAction,
    resourceDescriptor: material.resourceDescriptor,
    declaredFields: material.declaredFields,
    expectedResourceInstanceDigest: material.expectedResourceInstanceDigest,
  };
}

/** 2026-aligned first-hop AuthorizationScope / RequestBinding cloned from the frozen vector payload. */
export function contextScopeFixture(material, overrides = {}) {
  const payload = vectorAcceptPayload();
  const scope = structuredClone(payload.authorization_scope);
  scope.not_after = "2026-01-01T00:00:30.000Z";
  Object.assign(scope, overrides);
  return { scope, binding: structuredClone(payload.request_binding), scopeOptions: scopeOptionsFor(material) };
}

/** Child AuthorizationScope for continuation/attenuation tests. */
export function attenuableChildScope(parentScope, material, overrides = {}) {
  const scopeOptions = scopeOptionsFor(material);
  const parentDigest = authorizationScopeDigest(parentScope, scopeOptions);
  return {
    ...structuredClone(parentScope),
    parent_scope_digest: parentDigest,
    not_after: "2026-01-01T00:00:15.000Z",
    ...overrides,
  };
}

export function runtimeContextSetup({ trust = buildRuntimeFs02() } = {}) {
  const input = vectorAcceptInput();
  const binding = new PortBinding(TRUST_DOMAIN, SERVICE_ID, WORKLOAD_ID);
  const clock = new ManualClock(TEST_NOW);
  const keyRef = "keyref-context-envelope";
  const providerKeys = [
    {
      keyRef,
      privateKey: trust.workloadKey.privateKey,
      privateJwk: trust.workloadKey.privateJwk,
      publicJwk: trust.workloadKey.publicJwk,
      thumbprint: trust.workloadKey.thumbprint,
      kid: trust.workloadKey.kid,
    },
  ];
  const keyProvider = new TestKeyProvider(binding, providerKeys);
  const config = buildTestSdkConfig({ clock, keyProvider });
  const material = materialFromTrust(trust);
  return { input, binding, clock, keyProvider, config, keyRef, trust, material };
}

export function verifyActorFixtureWithRuntimeTrust(trust, { bodyOverrides = {}, expectationOverrides = {}, effectiveNow = TEST_NOW } = {}) {
  const assertion = signAssertionWith(trust.actorKey, defaultActorAssertionBody(bodyOverrides));
  const material = new TrustBundleMaterial(trust.bundle, { effectiveNow });
  const verifier = new IdentityVerifier({});
  return {
    assertion,
    material,
    verifier,
    expectation: new ActorAssertionExpectation({
      expectedIssuer: ACTOR_ISSUER,
      expectedAudiences: [ACTOR_AUDIENCE],
      effectiveNow,
      trustMaterial: material,
      ...expectationOverrides,
    }),
    credential: ActorAssertionCredential.fromObject(assertion),
  };
}
