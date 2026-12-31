import assert from "node:assert/strict";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { generateKeyPairSync } from "node:crypto";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { canonicalize } from "@foundation/sdk-core";
import {
  BootstrapRequest,
  BootstrapTrustPin,
  Cancellation,
  ContractError,
  Deadline,
  EndpointPurpose,
  HttpLimits,
  HttpRequest,
  PortBinding,
  ReplayDisposition,
  SnapshotWatermark,
  SystemClock,
  VerifiedMaterialBundle,
  callHttpTransport,
  publicKeyThumbprint,
  sha256Digest,
} from "@foundation/sdk-node";

import { PortalDatabase } from "../../dist/db.js";
import { loadEd25519PrivateKeyFile } from "../../dist/keys.js";
import {
  FileSnapshotStore,
  NodeHttpTransport,
  PORTAL_WORKLOAD_KEY_REF,
  ProtectedFileKeyProvider,
  UnconfiguredBootstrapAuthority,
} from "../../dist/runtime-ports.js";
import { PgReplayStore } from "../../dist/store.js";
import {
  makeTestMaterial,
  randomHex,
  startLoopbackServer,
} from "../support/harness.mjs";


function requireEnv(name) {
  const value = process.env[name];
  if (typeof value !== "string" || value.length === 0) {
    throw new Error(`real component test environment is incomplete: ${name}`);
  }
  return value;
}

function options() {
  return {
    deadline: Deadline.fromTimeoutMs(5000, { monotonicNowNs: new SystemClock().monotonic() }),
    cancellation: new Cancellation(),
  };
}

function databaseConfig() {
  return {
    host: requireEnv("FOUNDATION_TEST_BOOTSTRAP_HOST"),
    port: Number(requireEnv("FOUNDATION_TEST_BOOTSTRAP_PORT")),
    name: requireEnv("FOUNDATION_TEST_CORE_DB_NAME"),
    user: "foundation_core_app",
    passwordFile: requireEnv("FOUNDATION_TEST_CORE_APP_PASSWORD_FILE"),
    sslmode: "disable",
    connectTimeoutSeconds: 10,
    statementTimeoutMs: 60_000,
  };
}

function bundleFor(binding, digestFiller, trustRevision, identityRevision) {
  const snapshotBytes = new TextEncoder().encode(`snapshot-${digestFiller}`);
  const snapshotDigest = sha256Digest(snapshotBytes);
  const watermark = new SnapshotWatermark({
    policyRevision: 1n,
    policyHeadRevision: 1n,
    identityRevision,
    identityEpoch: 0n,
    trustRevision,
    trustEpoch: 1n,
    registrationRevision: 1n,
    revocationOrdinal: 1n,
    digest: snapshotDigest,
  });
  return new VerifiedMaterialBundle({
    snapshotBytes,
    snapshotDigest,
    watermark,
    trustDomain: binding.trustDomain,
    serviceId: binding.serviceId,
    workloadId: binding.workloadId,
    attestationId: `att_${digestFiller}`,
    issuedAt: new Date(Date.now() - 1000),
    validUntil: new Date(Date.now() + 60_000),
    maxStaleMs: 10_000,
    capabilities: new Set(),
  });
}

test("PgReplayStore atomically consumes, replays, conflicts and expires cross-instance rows", async () => {
  const db = new PortalDatabase(databaseConfig());
  const binding = new PortBinding("unit-trust", "portal-bff", "portal-bff");
  const tenantId = `unit-${randomHex(6)}`;
  try {
    await db.withTenantTransaction(tenantId, async (client) => {
      await client.query(
        "INSERT INTO foundation_identity.tenants (tenant_id, state, revision, canonical_bytes) VALUES ($1, 'ACTIVE', 1, $2)",
        [tenantId, Buffer.from(canonicalize({ tenant_id: tenantId, state: "ACTIVE", revision: 1 }))],
      );
    });
    const store = new PgReplayStore(db, binding, tenantId);
    assert.equal(store.productionBacked, true);
    assert.equal(store.persistentCrossInstance, true);
    assert.equal(store.atomic, true);
    assert.equal(store.binding.equals(binding), true);
    const namespace = "context_envelope_jti";
    const key = "omni.foundation.replay-owner.v1:abc";
    const digestA = "sha256:" + "a".repeat(64);
    const digestB = "sha256:" + "b".repeat(64);
    assert.equal(await store.consume(namespace, key, digestA, 60_000, options()), ReplayDisposition.NEW);
    assert.equal(await store.consume(namespace, key, digestA, 60_000, options()), ReplayDisposition.REPLAY);
    assert.equal(await store.consume(namespace, key, digestB, 60_000, options()), ReplayDisposition.CONFLICT);
    await assert.rejects(store.consume("Bad Namespace", key, digestA, 60_000, options()), (error) => error instanceof ContractError && error.error_code === "invalid_request");

    const expiringKey = "omni.foundation.replay-owner.v1:expiring";
    assert.equal(await store.consume(namespace, expiringKey, digestA, 20, options()), ReplayDisposition.NEW);
    await new Promise((resolve) => setTimeout(resolve, 120));
    assert.equal(await store.consume(namespace, expiringKey, digestB, 60_000, options()), ReplayDisposition.NEW);
    assert.equal(await store.consume(namespace, expiringKey, digestB, 60_000, options()), ReplayDisposition.REPLAY);

    const concurrentKey = "omni.foundation.replay-owner.v1:concurrent";
    const outcomes = await Promise.all(
      Array.from({ length: 8 }, () => store.consume(namespace, concurrentKey, digestA, 60_000, options())),
    );
    assert.equal(outcomes.filter((item) => item === ReplayDisposition.NEW).length, 1);
    assert.equal(outcomes.filter((item) => item === ReplayDisposition.REPLAY).length, 7);

    const conflictKey = "omni.foundation.replay-owner.v1:conflict";
    const mixed = await Promise.all([
      store.consume(namespace, conflictKey, digestA, 60_000, options()),
      store.consume(namespace, conflictKey, digestB, 60_000, options()),
      store.consume(namespace, conflictKey, digestA, 60_000, options()),
      store.consume(namespace, conflictKey, digestB, 60_000, options()),
    ]);
    assert.equal(mixed.filter((item) => item === ReplayDisposition.NEW).length, 1);
    assert.equal(mixed.some((item) => item === ReplayDisposition.CONFLICT), true);

    const rows = await db.withTenantTransaction(tenantId, async (client) => {
      const result = await client.query(
        "SELECT namespace, owner_key, binding_digest FROM foundation_identity.portal_replay_records ORDER BY owner_key",
      );
      return result.rows;
    });
    assert.equal(rows.length, 4);
  } finally {
    await db.close();
  }
});

test("FileSnapshotStore persists bundles atomically and enforces watermark CAS", async () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "portal-snapshot-"));
  chmodSync(dir, 0o700);
  try {
    const binding = new PortBinding("unit-trust", "portal-bff", "portal-bff");
    const store = new FileSnapshotStore(binding, dir);
    assert.equal(store.productionBacked, true);
    assert.equal(store.persistent, true);
    assert.equal(store.atomicCompareAndSave, true);
    assert.equal(await store.load(options()), null);
    const first = bundleFor(binding, "one", 1, 1);
    const saved = await store.compareAndSave(null, first, options());
    assert.equal(saved.digest, first.watermark.digest);
    const loaded = await store.load(options());
    assert.equal(loaded.snapshotDigest, first.snapshotDigest);
    assert.equal(loaded.watermark.digest, first.watermark.digest);
    assert.equal(Buffer.from(loaded.snapshotBytes).toString("utf8"), "snapshot-one");

    const second = bundleFor(binding, "two", 2, 2);
    await assert.rejects(store.compareAndSave(null, second, options()), (error) => error instanceof ContractError && error.error_code === "revision_conflict");
    await assert.rejects(store.compareAndSave(second.watermark, second, options()), (error) => error instanceof ContractError && error.error_code === "revision_conflict");

    const outcomes = await Promise.allSettled([
      store.compareAndSave(saved, second, options()),
      store.compareAndSave(saved, second, options()),
    ]);
    assert.equal(outcomes.filter((item) => item.status === "fulfilled").length, 1);
    assert.equal(
      outcomes.filter((item) => item.status === "rejected" && item.reason?.error_code === "revision_conflict").length,
      1,
    );

    const regressed = bundleFor(binding, "three", 1, 1);
    await assert.rejects(store.compareAndSave(second.watermark, regressed, options()), (error) => error instanceof ContractError && error.error_code === "revision_conflict");
    const otherBinding = new PortBinding("unit-trust", "other-service", "other-workload");
    await assert.rejects(store.compareAndSave(second.watermark, bundleFor(otherBinding, "four", 3, 3), options()), (error) => error instanceof ContractError && error.error_code === "integrity_error");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("NodeHttpTransport enforces stage budgets, size limits and rejects redirects", async () => {
  const binding = new PortBinding("unit-trust", "portal-bff", "portal-bff");
  const transport = new NodeHttpTransport(binding);
  assert.equal(transport.productionBacked, true);
  assert.deepEqual([...transport.purposes].sort(), ["attestation", "bootstrap", "snapshot"]);
  const clock = new SystemClock();
  const callOptions = () => ({
    clock,
    deadline: Deadline.fromTimeoutMs(3000, { monotonicNowNs: clock.monotonic() }),
    cancellation: new Cancellation(),
  });
  const successful = await startLoopbackServer((request, response, body) => {
    response.writeHead(200, { "content-type": "application/json" });
    response.end(JSON.stringify({ method: request.method, length: body.length }));
  });
  try {
    const request = new HttpRequest(
      EndpointPurpose.BOOTSTRAP,
      "GET",
      `${successful.origin}/bootstrap`,
      [],
      new Uint8Array(0),
    );
    const limits = new HttpLimits(200, 1500, 1500, 1500, 2500, 1024, 4096);
    const response = await callHttpTransport(transport, request, limits, callOptions());
    assert.equal(response.status, 200);
    assert.equal(JSON.parse(Buffer.from(response.body).toString("utf8")).method, "GET");
    const oversizedRequest = new HttpRequest(
      EndpointPurpose.BOOTSTRAP,
      "POST",
      `${successful.origin}/bootstrap`,
      [],
      new Uint8Array(2048),
    );
    await assert.rejects(callHttpTransport(transport, oversizedRequest, limits, callOptions()), (error) => error instanceof ContractError && error.error_code === "limit_exceeded");
  } finally {
    await successful.close();
  }

  const redirecting = await startLoopbackServer((request, response) => {
    response.writeHead(302, { location: "http://127.0.0.1:1/other" });
    response.end();
  });
  try {
    const request = new HttpRequest(EndpointPurpose.BOOTSTRAP, "GET", `${redirecting.origin}/bootstrap`, [], new Uint8Array(0));
    const limits = new HttpLimits(200, 1500, 1500, 1500, 2500, 1024, 4096);
    await assert.rejects(callHttpTransport(transport, request, limits, callOptions()), (error) => error instanceof ContractError && error.error_code === "forbidden");
  } finally {
    await redirecting.close();
  }

  const oversized = await startLoopbackServer((request, response) => {
    response.writeHead(200, { "content-type": "application/json" });
    response.end("x".repeat(5000));
  });
  try {
    const request = new HttpRequest(EndpointPurpose.BOOTSTRAP, "GET", `${oversized.origin}/bootstrap`, [], new Uint8Array(0));
    const limits = new HttpLimits(200, 1500, 1500, 1500, 2500, 1024, 4096);
    await assert.rejects(callHttpTransport(transport, request, limits, callOptions()), (error) => error instanceof ContractError && error.error_code === "limit_exceeded");
  } finally {
    await oversized.close();
  }

  const slow = await startLoopbackServer((request, response) => {
    setTimeout(() => {
      response.writeHead(200, { "content-type": "application/json" });
      response.end("{}");
    }, 500);
  });
  try {
    const request = new HttpRequest(EndpointPurpose.BOOTSTRAP, "GET", `${slow.origin}/bootstrap`, [], new Uint8Array(0));
    const limits = new HttpLimits(50, 100, 100, 100, 150, 1024, 4096);
    await assert.rejects(callHttpTransport(transport, request, limits, callOptions()), (error) => error instanceof ContractError && error.error_code === "timeout");
  } finally {
    await slow.close();
  }
});

test("ProtectedFileKeyProvider signs only CONTEXT_ENVELOPE payloads and UnconfiguredBootstrapAuthority fails closed", async () => {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const publicJwk = publicKey.export({ format: "jwk" });
  const privateJwk = privateKey.export({ format: "jwk" });
  const dir = mkdtempSync(path.join(os.tmpdir(), "portal-key-"));
  chmodSync(dir, 0o700);
  try {
    const keyFile = path.join(dir, "workload.json");
    writeFileSync(
      keyFile,
      JSON.stringify({ kty: "OKP", crv: "Ed25519", x: publicJwk.x, d: privateJwk.d }),
      { mode: 0o600 },
    );
    chmodSync(keyFile, 0o600);
    const loaded = loadEd25519PrivateKeyFile(keyFile, "workload key file");
    const binding = new PortBinding("unit-trust", "portal-bff", "portal-bff");
    const provider = new ProtectedFileKeyProvider(binding, PORTAL_WORKLOAD_KEY_REF, keyFile);
    assert.equal(provider.productionBacked, true);
    assert.deepEqual([...provider.purposes], ["context_envelope"]);
    const metadata = await provider.publicMetadata(PORTAL_WORKLOAD_KEY_REF, options());
    assert.equal(metadata.thumbprint, loaded.thumbprint);
    assert.equal(metadata.purposes.has("context_envelope"), true);
    const payload = new TextEncoder().encode("signing-input");
    const signature = await provider.sign(PORTAL_WORKLOAD_KEY_REF, payload, "context_envelope", options());
    assert.equal(signature.algorithm, "EdDSA");
    assert.equal(signature.value.length, 64);
    const { verify, createPublicKey } = await import("node:crypto");
    assert.equal(verify(null, payload, createPublicKey(privateKey), signature.value), true);

    await assert.rejects(provider.sign("other-key", payload, "context_envelope", options()), (error) => error instanceof ContractError && error.error_code === "invalid_request");
    await assert.rejects(provider.sign(PORTAL_WORKLOAD_KEY_REF, payload, "audit_record", options()), (error) => error instanceof ContractError && error.error_code === "forbidden");
    const cancelled = options();
    cancelled.cancellation.cancel("test");
    await assert.rejects(provider.sign(PORTAL_WORKLOAD_KEY_REF, payload, "context_envelope", cancelled), (error) => error instanceof ContractError && error.error_code === "cancelled");

    const authority = new UnconfiguredBootstrapAuthority(binding);
    assert.equal(authority.productionBacked, true);
    assert.equal(authority.binding.equals(binding), true);
    const pinJwk = { kty: "OKP", crv: "Ed25519", x: publicJwk.x };
    const rootPin = BootstrapTrustPin.fromMapping({
      trust_domain: "unit-trust",
      root_id: "root_1",
      min_root_revision: "1",
      root_digest: "sha256:" + "a".repeat(64),
      public_key_jwk: pinJwk,
      public_key_thumbprint: publicKeyThumbprint(pinJwk),
    });
    const request = new BootstrapRequest({
      requestId: "req_test",
      nonce: "A".repeat(43),
      serviceId: "portal-bff",
      workloadId: "portal-bff",
      manifestDigest: "sha256:" + "b".repeat(64),
      manifestSourceVersion: "1",
      contractVersion: "1.0",
      requiredCapabilities: new Set(),
      trustDomain: "unit-trust",
      rootPin,
      minTrustRevision: 1,
      trustEpoch: 1,
      previousWatermark: null,
    });
    await assert.rejects(authority.bootstrap(request, options()), (error) => error instanceof ContractError && error.error_code === "unavailable");
    await assert.rejects(authority.refresh(request, options()), (error) => error instanceof ContractError && error.error_code === "unavailable");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("material builder stays aligned with the keys loader for unit fixtures", () => {
  const material = makeTestMaterial();
  assert.equal(material.schema, "portal-bff.material.v1");
  assert.equal(material.effective_action.effective_category, "LOCAL_READ");
});
