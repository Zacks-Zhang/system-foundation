import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

import { ContractError, FoundationSdk, Runtime, RuntimeState, RuntimeBootstrapError, VerifiedBootstrap } from "../../dist/index.js";
import { makeHarness, STALE_MS, cloneWatermark } from "../support.mjs";

const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
async function waitFor(predicate, timeoutMs = 1000) {
  const started = Date.now();
  while (!predicate()) { if (Date.now() - started > timeoutMs) throw new Error("waitFor timeout"); await wait(1); }
}
const code = (e) => e.error_code;

test("six states are observable, transitions fail closed, and close is idempotent", async () => {
  const h = makeHarness({ maxBootstrapAttempts: 1 });
  const runtime = new Runtime(h.config);
  assert.equal(runtime.health().state, RuntimeState.EMPTY);
  await assert.rejects(runtime.refreshNow(), (e) => code(e) === "invalid_transition");
  let release; h.authority.bootstrapGate = new Promise((r) => { release = r; });
  const booting = runtime.bootstrap();
  await waitFor(() => h.authority.bootstrapCalls.length === 1);
  assert.equal(runtime.health().state, RuntimeState.BOOTSTRAPPING);
  assert.equal(runtime.health().readiness, false);
  release(); await booting;
  assert.equal(runtime.health().state, RuntimeState.READY);
  assert.equal(runtime.capabilities().size, h.config.requiredCapabilities.size);
  h.clock.advance(100); h.authority.refreshOutcomes.push(new ContractError("unavailable", "Core refresh unavailable"));
  await assert.rejects(runtime.refreshNow(), (e) => code(e) === "unavailable");
  assert.equal(runtime.health().state, RuntimeState.DEGRADED);
  h.clock.advance(100); await runtime.refreshNow(); assert.equal(runtime.health().state, RuntimeState.READY);
  h.clock.advance(STALE_MS); assert.equal(runtime.health().state, RuntimeState.STALE);
  await runtime.bootstrap(); assert.equal(runtime.health().state, RuntimeState.READY);
  h.clock.monotonicBack(1); assert.equal(runtime.health().state, RuntimeState.BLOCKED);
  h.clock.advance(1000); await runtime.bootstrap(); assert.equal(runtime.health().state, RuntimeState.READY);
  await runtime.close(100); assert.equal(runtime.health().state, RuntimeState.EMPTY); assert.equal(runtime.capabilities().size, 0);
  await runtime.close(100);
  await assert.rejects(runtime.bootstrap(), (e) => code(e) === "runtime_closed");
  assert.equal(runtime._tasks.size, 0);
});

test("bootstrap failure returns no ready instance and preserves honest health", async () => {
  const h = makeHarness({ maxBootstrapAttempts: 1 });
  h.authority.bootstrapOutcomes.push(new ContractError("unavailable", "Core is unreachable"));
  await assert.rejects(FoundationSdk.bootstrap(h.config), (e) => e instanceof RuntimeBootstrapError && e.error_code === "unavailable" && e.health.state === RuntimeState.STALE && e.health.readiness === false);
  const h2 = makeHarness({ maxBootstrapAttempts: 1 });
  h2.authority.bootstrapOutcomes.push(() => { const request = h2.authority.bootstrapCalls.at(-1); const v = h2.authority.makeVerified(request); return new VerifiedBootstrap({ ...v, pinnedRootId: "other_root" }); });
  await assert.rejects(FoundationSdk.bootstrap(h2.config), (e) => e.error_code === "unauthenticated" && e.health.state === RuntimeState.BLOCKED && e.health.capabilities.size === 0);
});

test("bootstrap retries are bounded and each request is fresh", async () => {
  const h = makeHarness({ maxBootstrapAttempts: 2 });
  h.authority.bootstrapOutcomes.push(new ContractError("unavailable", "first attempt"));
  const runtime = await FoundationSdk.bootstrap(h.config);
  assert.equal(runtime.health().state, RuntimeState.READY);
  assert.equal(h.authority.bootstrapCalls.length, 2);
  assert.notEqual(h.authority.bootstrapCalls[0].requestId, h.authority.bootstrapCalls[1].requestId);
  assert.notEqual(h.authority.bootstrapCalls[0].nonce, h.authority.bootstrapCalls[1].nonce);
  await runtime.close(0);
});

test("bootstrap deadline is enforced against a non-returning authority", async () => {
  const h = makeHarness({ maxBootstrapAttempts: 1 });
  const init = { ...h.config, limits: new (h.config.limits.constructor)({ ...h.config.limits, bootstrapTimeoutMs: 20 }) };
  delete init._allowTestAdapters; delete init._manifestDigest; delete init._manifestCapabilities;
  const config = h.config.constructor.forTestsOnly(init);
  config.bootstrapAuthority.bootstrap = async () => new Promise(() => {});
  h.authority.bootstrap = config.bootstrapAuthority.bootstrap;
  const started = Date.now();
  await assert.rejects(FoundationSdk.bootstrap(config), (e) => e.error_code === "timeout" && e.health.state === RuntimeState.STALE && Date.now() - started < 500);
});

test("restart with persisted material still requires online bootstrap; reuse of attestation is blocked", async () => {
  const h = makeHarness({ maxBootstrapAttempts: 1 });
  const first = await FoundationSdk.bootstrap(h.config); await first.close(0);
  const persisted = h.snapshotStore.bundle; assert.ok(persisted);
  h.authority.bootstrapOutcomes.push(new ContractError("unavailable", "Core is offline"));
  await assert.rejects(FoundationSdk.bootstrap(h.config), (e) => e.error_code === "unavailable" && e.health.state === RuntimeState.STALE);
  const h2 = makeHarness({ maxBootstrapAttempts: 1 });
  const first2 = await FoundationSdk.bootstrap(h2.config); await first2.close(0); const old = h2.snapshotStore.bundle; h2.clock.advance(100);
  h2.authority.bootstrapOutcomes.push(() => { const request = h2.authority.bootstrapCalls.at(-1); const v = h2.authority.makeVerified(request); return new VerifiedBootstrap({ ...v, attestationId: old.attestationId, issuedAt: old.issuedAt }); });
  await assert.rejects(FoundationSdk.bootstrap(h2.config), (e) => e.error_code === "integrity_error" && e.health.state === RuntimeState.BLOCKED);
});

test("an old refresh generation cannot overwrite newer STALE state", async () => {
  const h = makeHarness({ maxBootstrapAttempts: 1 });
  const runtime = await FoundationSdk.bootstrap(h.config);
  let release; h.authority.refreshGate = new Promise((r) => { release = r; });
  const refresh = runtime.refreshNow();
  await waitFor(() => h.authority.refreshCalls.length === 1);
  h.clock.advance(STALE_MS + 1); assert.equal(runtime.health().state, RuntimeState.STALE);
  release();
  await assert.rejects(refresh, (e) => e.error_code === "superseded_refresh");
  assert.equal(runtime.health().state, RuntimeState.STALE);
  await runtime.close(0);
});

test("same watermark with a different digest is not degradable and blocks without replacing material", async () => {
  const h = makeHarness({ maxBootstrapAttempts: 1 });
  const runtime = await FoundationSdk.bootstrap(h.config);
  h.clock.advance(100);
  h.authority.refreshOutcomes.push(() => { const request = h.authority.refreshCalls.at(-1); const v = h.authority.makeVerified(request, false); const snap = new TextEncoder().encode("other-snapshot"); const d = "sha256:" + createHash("sha256").update(snap).digest("hex"); const wm = cloneWatermark(runtime._material.watermark, { digest: d }); return new VerifiedBootstrap({ ...v, attestationId: "att_2", issuedAt: new Date(v.issuedAt.getTime() + 1), snapshotBytes: snap, snapshotDigest: d, watermark: wm }); });
  try {
    await assert.rejects(runtime.refreshNow(), (e) => e.error_code === "integrity_error");
    assert.equal(runtime.health().state, RuntimeState.BLOCKED);
  } finally { await runtime.close(0); }
});
