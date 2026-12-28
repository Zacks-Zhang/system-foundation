import test from "node:test";
import assert from "node:assert/strict";

import { Cancellation, ContractError, FoundationSdk, Runtime, RuntimeState } from "../../dist/index.js";
import { makeHarness } from "../support.mjs";

const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
async function waitFor(predicate, timeoutMs = 1000) {
  const started = Date.now();
  while (!predicate()) { if (Date.now() - started > timeoutMs) throw new Error("waitFor timeout"); await wait(1); }
}

test("explicit cancellation never publishes READY and converges to STALE", async () => {
  const h = makeHarness({ maxBootstrapAttempts: 1 });
  const runtime = new Runtime(h.config);
  h.authority.bootstrapGate = new Promise(() => {});
  const token = new Cancellation();
  const pending = runtime.bootstrap(token);
  await waitFor(() => h.authority.bootstrapCalls.length === 1);
  token.cancel("caller-cancelled");
  await assert.rejects(pending, (e) => e.error_code === "cancelled");
  assert.equal(runtime.health().state, RuntimeState.STALE);
  assert.equal(runtime.health().readiness, false);
  await runtime.close(0);
  assert.equal(runtime._tasks.size, 0);
});

test("close cancels in-flight bootstrap and is idempotent", async () => {
  const h = makeHarness({ maxBootstrapAttempts: 1 });
  const runtime = new Runtime(h.config);
  h.authority.bootstrapGate = new Promise(() => {});
  const pending = runtime.bootstrap();
  await waitFor(() => h.authority.bootstrapCalls.length === 1);
  await runtime.close(25);
  await assert.rejects(pending, (e) => e.error_code === "runtime_closed");
  assert.equal(runtime.health().state, RuntimeState.EMPTY);
  await runtime.close(0);
  assert.equal(runtime._tasks.size, 0);
});

test("background refresh is bounded and stops after close", async () => {
  const h = makeHarness({ maxBootstrapAttempts: 1, refreshIntervalMs: 20 });
  const runtime = await FoundationSdk.bootstrap(h.config);
  await waitFor(() => h.authority.refreshCalls.length >= 1, 1000);
  const before = h.authority.refreshCalls.length;
  await runtime.close(100);
  await wait(50);
  assert.equal(h.authority.refreshCalls.length, before);
  assert.equal(runtime._tasks.size, 0);
});

test("a save that consumes the freshness window results in STALE without READY publication", async () => {
  const h = makeHarness({ maxBootstrapAttempts: 1 });
  let n = 0;
  h.snapshotStore.compareAndSave = async (expected, bundle) => { n += 1; h.clock.wall = new Date(h.clock.wall.getTime() + 10_000); h.snapshotStore.bundle = bundle; return bundle.watermark; };
  const runtime = new Runtime(h.config);
  await assert.rejects(runtime.bootstrap(), (e) => e.error_code === "snapshot_stale");
  assert.equal(n, 1); assert.equal(runtime.health().state, RuntimeState.STALE);
  await runtime.close(0);
});

test("a non-isolatable refresh integrity error blocks and clears capabilities", async () => {
  const h = makeHarness({ maxBootstrapAttempts: 1 });
  const runtime = await FoundationSdk.bootstrap(h.config);
  h.authority.refreshOutcomes.push(new ContractError("integrity_error", "malformed signature structure"));
  await assert.rejects(runtime.refreshNow(), (e) => e.error_code === "integrity_error");
  assert.equal(runtime.health().state, RuntimeState.BLOCKED);
  assert.equal(runtime.capabilities().size, 0);
  await runtime.close(0);
});

test("an older candidate is isolated as DEGRADED without replacing current material", async () => {
  const h = makeHarness({ maxBootstrapAttempts: 1 });
  const runtime = await FoundationSdk.bootstrap(h.config);
  const before = runtime._material; const stored = h.snapshotStore.bundle;
  h.authority.refreshOutcomes.push(() => { const request = h.authority.refreshCalls.at(-1); const v = h.authority.makeVerified(request); return new (v.constructor)({ ...v, watermark: new (v.watermark.constructor)({ policyRevision: Number(v.watermark.policyRevision) - 2, policyHeadRevision: v.watermark.policyHeadRevision, identityRevision: v.watermark.identityRevision, identityEpoch: v.watermark.identityEpoch, trustRevision: v.watermark.trustRevision, trustEpoch: v.watermark.trustEpoch, registrationRevision: v.watermark.registrationRevision, revocationOrdinal: v.watermark.revocationOrdinal, digest: v.watermark.digest }) }); });
  await assert.rejects(runtime.refreshNow(), (e) => e.error_code === "revision_conflict");
  assert.equal(runtime.health().state, RuntimeState.DEGRADED);
  assert.equal(runtime._material, before); assert.equal(h.snapshotStore.bundle, stored);
  await runtime.close(0);
});




test("close reports close_timeout when a task does not converge and keeps honest health", async () => {
  const h = makeHarness(); const runtime = new Runtime(h.config);
  runtime._tasks.add(new Promise(() => {}));
  await assert.rejects(runtime.close(0), (e) => e.error_code === "close_timeout");
  assert.equal(runtime.health().state, RuntimeState.EMPTY);
  assert.equal(runtime.health().reasonCode, "close_timeout");
  assert.equal(runtime.health().readiness, false);
});
