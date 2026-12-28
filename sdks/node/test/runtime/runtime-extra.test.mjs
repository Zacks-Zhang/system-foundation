import test from "node:test";
import assert from "node:assert/strict";

import { FoundationSdk, RuntimeState, ContractError } from "../../dist/index.js";
import { makeHarness, cloneWatermark, STALE_MS, FaultingClock, ManualClock } from "../support.mjs";
import { AnchoredClock } from "../../dist/index.js";

const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
async function waitFor(predicate) { for (let i = 0; i < 1000 && !predicate(); i++) await wait(1); if (!predicate()) throw new Error("timeout"); }

test("in-flight refresh monotonic regression blocks publication", async () => {
  const h = makeHarness({ maxBootstrapAttempts: 1 }); const runtime = await FoundationSdk.bootstrap(h.config);
  let release; h.authority.refreshGate = new Promise((r) => { release = r; });
  const refresh = runtime.refreshNow(); await waitFor(() => h.authority.refreshCalls.length === 1);
  h.clock.monotonicBack(1); release();
  await assert.rejects(refresh, (e) => e.error_code === "clock_regression");
  assert.equal(runtime.health().state, RuntimeState.BLOCKED);
  await runtime.close(0);
});

test("SnapshotStore watermark regression blocks the runtime", async () => {
  const h = makeHarness({ maxBootstrapAttempts: 1 }); const runtime = await FoundationSdk.bootstrap(h.config);
  h.snapshotStore.returnWatermark = cloneWatermark(h.snapshotStore.bundle.watermark, { policyRevision: 1 });
  h.clock.advance(100);
  await assert.rejects(runtime.refreshNow(), (e) => e.error_code === "persistent_state_conflict");
  assert.equal(runtime.health().state, RuntimeState.BLOCKED); assert.equal(runtime.capabilities().size, 0);
  await runtime.close(0);
});

test("an already stale refresh candidate never reaches save and keeps current material", async () => {
  const h = makeHarness({ maxBootstrapAttempts: 1 }); const runtime = await FoundationSdk.bootstrap(h.config);
  const previous = runtime._material; const before = h.snapshotStore.saves;
  h.authority.refreshOutcomes.push(() => { const request = h.authority.refreshCalls.at(-1); const v = h.authority.makeVerified(request); return new (v.constructor)({ ...v, maxStaleMs: 100 }); });
  await assert.rejects(runtime.refreshNow(), (e) => e.error_code === "snapshot_stale");
  assert.equal(h.snapshotStore.saves, before); assert.equal(runtime._material, previous);
  assert.equal(runtime.health().state, RuntimeState.DEGRADED);
  await runtime.close(0);
});

test("a clock adapter failure during health converges to STALE without auto recovery", async () => {
  const h = makeHarness({ maxBootstrapAttempts: 1 }); const runtime = await FoundationSdk.bootstrap(h.config);
  const fc = new FaultingClock(h.clock); // separate source: replace runtime anchored clock's clock is internal
  // Use the original h.clock path via replacing its methods temporarily.
  const original = h.clock.wallTime.bind(h.clock);
  h.clock.wallTime = () => { throw new Error("adapter secret"); };
  assert.equal(runtime.health().state, RuntimeState.STALE);
  h.clock.wallTime = original;
  assert.equal(runtime.health().state, RuntimeState.STALE);
  await runtime.close(0);
});

test("capability intersection excludes extra Core capabilities", async () => {
  const h = makeHarness({ maxBootstrapAttempts: 1 });
  h.authority.bootstrapOutcomes.push(() => { const request = h.authority.bootstrapCalls.at(-1); const v = h.authority.makeVerified(request); return new (v.constructor)({ ...v, capabilities: new Set([...v.capabilities, "urn:omni:capability:foundation:not-implemented"]) }); });
  const runtime = await FoundationSdk.bootstrap(h.config);
  assert.equal(runtime.capabilities().has("urn:omni:capability:foundation:not-implemented"), false);
  await runtime.close(0);
});
