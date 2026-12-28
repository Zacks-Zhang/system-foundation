import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

import { ContractError, EndpointPurpose, FoundationSdk, KeyPurpose, RuntimeLimits, RuntimeState, SdkConfig, HttpLimits, CoreEndpoint } from "../../dist/index.js";
import { FakeHttpTransport, FakeKeyProvider, FakeReplayStore, FakeSnapshotStore, makeHarness, REQUIRED_CAPABILITIES } from "../support.mjs";

function assertCode(fn, code = "invalid_configuration") {
  try { fn(); } catch (error) { assert.equal(error instanceof ContractError, true); assert.equal(error.error_code, code); return; }
  assert.fail("expected ContractError");
}
function rebuild(h, patch = {}) { return new SdkConfig({ ...h.config, ...patch }); }

test("production configuration cross-checks the injected contract", () => {
  const h = makeHarness({ production: true }); const c = h.config;
  assert.deepEqual(c.binding().equals(h.binding), true);
  assert.equal(c.rootPin.trustDomain, c.trustDomain);
  assert.deepEqual([...c.requiredCapabilities], [...REQUIRED_CAPABILITIES]);
  assert.ok(c.manifestDigest.startsWith("sha256:"));
  assert.equal(c.manifestRawDigest, "sha256:" + createHash("sha256").update(c.manifestBytes).digest("hex"));
});

test("digest-only and cross bound pin mismatches are rejected", () => {
  const h = makeHarness({ production: true });
  assertCode(() => rebuild(h, { rootPin: h.pin.toWireObject() }));
  assertCode(() => rebuild(h, { trustDomain: "other_trust" }));
  assertCode(() => rebuild(h, { minTrustRevision: -1 }));
});

test("identity, manifest, capability and endpoint mismatches are rejected", () => {
  const h = makeHarness(); const c = h.config;
  assertCode(() => rebuild(h, { workloadId: "other_workload" }));
  assertCode(() => rebuild(h, { manifestSourceVersion: "8" }));
  assertCode(() => rebuild(h, { requiredCapabilities: new Set() }));
  assertCode(() => rebuild(h, { serviceId: "Invalid" }));
  assertCode(() => rebuild(h, { serviceId: "other_service" }));
  assertCode(() => rebuild(h, { coreEndpoints: c.coreEndpoints.slice(0, 2) }));
  const httpEndpoint = new CoreEndpoint(EndpointPurpose.SNAPSHOT, "http://core.example.test/snapshot");
  assertCode(() => rebuild(h, { coreEndpoints: [c.coreEndpoints[0], c.coreEndpoints[1], httpEndpoint] }));
  assertCode(() => rebuild(h, { coreEndpoints: [c.coreEndpoints[0], c.coreEndpoints[0], c.coreEndpoints[2]] }));
  const badTransport = new FakeHttpTransport(h.binding, new Set([EndpointPurpose.BOOTSTRAP, EndpointPurpose.ATTESTATION]), false);
  assertCode(() => rebuild(h, { httpTransport: badTransport }));
});

test("missing ports and wrong bindings are rejected", () => {
  const h = makeHarness({ production: true });
  assertCode(() => rebuild(h, { keyProvider: null }));
  assertCode(() => rebuild(h, { replayStore: null }));
  const wrongKey = new FakeKeyProvider(h.binding, new Set([KeyPurpose.CONTEXT_ENVELOPE]), true); wrongKey.binding = new (h.binding.constructor)("trust_prod", "docs", "other");
  assertCode(() => rebuild(h, { keyProvider: wrongKey }));
  const wrongTransport = new FakeHttpTransport(h.binding, new Set(Object.values(EndpointPurpose)), true); wrongTransport.binding = new (h.binding.constructor)("other_trust", "docs", "wl_docs");
  assertCode(() => rebuild(h, { httpTransport: wrongTransport }));
});

test("key purposes and restrictions are enforced", () => {
  const h = makeHarness({ production: true });
  assertCode(() => rebuild(h, { keyProvider: new FakeKeyProvider(h.binding, new Set([KeyPurpose.ASYNC_CONTEXT_RECORD]), true) }));
  assertCode(() => rebuild(h, { keyProvider: new FakeKeyProvider(h.binding, new Set(["root"]), true) }));
});

test("finite positive limits are required", () => {
  const h = makeHarness({ production: true });
  assert.throws(() => new RuntimeLimits({ ...h.config.limits, bootstrapTimeoutMs: 0 }), ContractError);
  assert.throws(() => new RuntimeLimits({ ...h.config.limits, maxBootstrapAttempts: 17 }), ContractError);
  assert.throws(() => new HttpLimits(50, 100, 100, 100, 10, 100, 100), ContractError);
});

test("production rejects test-only and memory default adapters; forTestsOnly owns marker", () => {
  const h = makeHarness();
  assertCode(() => new SdkConfig({ ...h.config }));
  const p = makeHarness({ production: true });
  const replay = new FakeReplayStore(p.binding, { productionBacked: true, persistentCrossInstance: false, atomic: true });
  assertCode(() => rebuild(p, { replayStore: replay }));
  const store = new FakeSnapshotStore(p.binding, { productionBacked: true, persistent: true, atomicCompareAndSave: false });
  assertCode(() => rebuild(p, { snapshotStore: store }));
  const transport = new FakeHttpTransport(p.binding, new Set(Object.values(EndpointPurpose)), false);
  assertCode(() => rebuild(p, { httpTransport: transport }));
  assertCode(() => SdkConfig.forTestsOnly({ ...h.config, allowTestAdapters: false }));
});

test("public SdkConfig constructor rejects a second test-mode argument while forTestsOnly remains available", () => {
  const h = makeHarness();
  const init = { ...h.config };
  delete init._allowTestAdapters; delete init._manifestDigest; delete init._manifestCapabilities;
  assertCode(() => new SdkConfig(init, true));
  assertCode(() => new SdkConfig(init, false));
  assert.equal(SdkConfig.forTestsOnly(init) instanceof SdkConfig, true);
  const declaration = readFileSync(new URL("../../dist/runtime/config.d.ts", import.meta.url), "utf8");
  assert.match(declaration, /constructor\(init: SdkConfigInit\);/);
  assert.doesNotMatch(declaration, /constructor\([^\n]*,/);
  assert.equal(declaration.includes("allowTestAdapters"), false);
});

test("exposed capability collections are detached snapshots and cannot alter READY admission", async () => {
  const h = makeHarness({ production: true, maxBootstrapAttempts: 1 });
  const required = [...h.config.requiredCapabilities];
  const manifest = [...h.config.manifestCapabilities];
  const forged = "urn:omni:capability:foundation:forged";
  const exposedRequired = h.config.requiredCapabilities;
  exposedRequired.clear(); exposedRequired.add(forged);
  const exposedManifest = h.config.manifestCapabilities;
  exposedManifest.clear(); exposedManifest.add(forged);
  assert.deepEqual([...h.config.requiredCapabilities], required);
  assert.deepEqual([...h.config.manifestCapabilities], manifest);
  const runtime = await FoundationSdk.bootstrap(h.config);
  assert.equal(runtime.health().state, RuntimeState.READY);
  assert.deepEqual([...runtime.capabilities()], required);
  const exposedValues = runtime.capabilities().values;
  exposedValues.clear(); exposedValues.add(forged);
  assert.equal(runtime.health().capabilities.has(forged), false);
  assert.deepEqual([...runtime.health().capabilities], required);
  assert.equal(runtime.health().readiness, true);
  await runtime.close(0);
});
