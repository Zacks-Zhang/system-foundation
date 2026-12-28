import test from "node:test";
import assert from "node:assert/strict";

import { Cancellation, ContractError, FoundationSdk, Runtime, RuntimeState } from "../../dist/index.js";
import { makeHarness, STALE_MS } from "../support.mjs";

const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
async function waitFor(predicate, timeoutMs = 1000) {
  const started = Date.now();
  while (!predicate()) { if (Date.now() - started > timeoutMs) throw new Error("waitFor timeout"); await wait(1); }
}

test("explicit cancellation never publishes READY and converges to STALE", async () => {
  const h = makeHarness({ maxBootstrapAttempts: 1 });
  const runtime = new Runtime(h.config);
  let releaseGate;
  h.authority.bootstrapGate = new Promise((resolve) => { releaseGate = resolve; });
  const token = new Cancellation();
  const pending = runtime.bootstrap(token);
  await waitFor(() => h.authority.bootstrapCalls.length === 1);
  token.cancel("caller-cancelled");
  await assert.rejects(pending, (e) => e.error_code === "cancelled");
  assert.equal(runtime.health().state, RuntimeState.STALE);
  assert.equal(runtime.health().readiness, false);
  releaseGate();
  await waitFor(() => runtime._tasks.size === 0);
  await runtime.close(0);
  assert.equal(runtime._tasks.size, 0);
});

test("close cancels in-flight bootstrap and is idempotent", async () => {
  const h = makeHarness({ maxBootstrapAttempts: 1 });
  const runtime = new Runtime(h.config);
  let called = false;
  h.authority.bootstrap = (_request, options) => new Promise((_resolve, reject) => {
    called = true;
    options.cancellation.onCancel(() => reject(new ContractError("cancelled", "adapter observed cancellation")));
  });
  const pending = runtime.bootstrap();
  await waitFor(() => called);
  const pendingRejected = assert.rejects(pending, (e) => e.error_code === "runtime_closed");
  await runtime.close(25);
  await pendingRejected;
  assert.equal(runtime.health().state, RuntimeState.EMPTY);
  await runtime.close(0);
  assert.equal(runtime._tasks.size, 0);
});

test("port timeout cancels only that call and retry publishes READY with a fresh request binding", async () => {
  const h = makeHarness({ maxBootstrapAttempts: 2, bootstrapTimeoutMs: 20 });
  const requests = []; const tokens = [];
  let releaseFirst;
  h.authority.bootstrap = (request, options) => {
    requests.push(request); tokens.push(options.cancellation);
    if (tokens.length === 1) return new Promise((resolve) => { releaseFirst = resolve; });
    return Promise.resolve(h.authority.makeVerified(request));
  };
  const runtime = new Runtime(h.config);
  try {
    await runtime.bootstrap();
    assert.equal(requests.length, 2);
    assert.equal(tokens[0].cancelled, true);
    assert.equal(tokens[1].cancelled, false);
    assert.notEqual(requests[0].requestId, requests[1].requestId);
    assert.notEqual(requests[0].nonce, requests[1].nonce);
    assert.equal(runtime.health().state, RuntimeState.READY);
  } finally {
    releaseFirst?.();
    await runtime.close(50);
  }
});

test("ignored-cancel pending ports keep close honest until they converge", async () => {
  const h = makeHarness({ maxBootstrapAttempts: 1, bootstrapTimeoutMs: 20 });
  let releasePort; let cancellationSignalled = false;
  h.authority.bootstrap = (_request, options) => {
    options.cancellation.onCancel(() => { cancellationSignalled = true; });
    return new Promise((resolve) => { releasePort = resolve; });
  };
  const runtime = new Runtime(h.config);
  await assert.rejects(runtime.bootstrap(), (error) => error.error_code === "timeout" && error.health.state === RuntimeState.STALE);
  assert.equal(cancellationSignalled, true);
  assert.equal(runtime._tasks.size, 1);
  await assert.rejects(runtime.close(0), (error) => error.error_code === "close_timeout");
  assert.equal(runtime.health().state, RuntimeState.EMPTY);
  assert.equal(runtime.health().reasonCode, "close_timeout");
  assert.equal(runtime._tasks.size, 1);
  releasePort();
  await waitFor(() => runtime._tasks.size === 0);
  await runtime.close(0);
  assert.equal(runtime.health().state, RuntimeState.EMPTY);
  assert.equal(runtime.health().reasonCode, "closed");
  assert.equal(runtime._tasks.size, 0);
});

test("synchronous bootstrap then close rejects before scheduling SnapshotStore.load", async () => {
  const h = makeHarness({ maxBootstrapAttempts: 1 });
  let loadCalls = 0;
  h.snapshotStore.load = () => { loadCalls += 1; return new Promise(() => {}); };
  const runtime = new Runtime(h.config);
  const booting = runtime.bootstrap();
  const bootingRejected = assert.rejects(booting, (error) => error.error_code === "runtime_closed");
  await runtime.close(50);
  await bootingRejected;
  assert.equal(loadCalls, 0);
  assert.equal(runtime.health().state, RuntimeState.EMPTY);
  assert.equal(runtime.health().reasonCode, "closed");
  assert.equal(runtime._tasks.size, 0);
});

test("pre-cancelled bootstrap rejects before scheduling SnapshotStore.load", async () => {
  const h = makeHarness({ maxBootstrapAttempts: 1 });
  let loadCalls = 0;
  h.snapshotStore.load = () => { loadCalls += 1; return new Promise(() => {}); };
  const runtime = new Runtime(h.config);
  const cancellation = new Cancellation();
  cancellation.cancel("caller-cancelled");
  await assert.rejects(runtime.bootstrap(cancellation), (error) => error.error_code === "cancelled");
  assert.equal(loadCalls, 0);
  assert.equal(runtime.health().state, RuntimeState.STALE);
  assert.equal(runtime._tasks.size, 0);
  await runtime.close(0);
});

test("close times out and retains an already-dispatched ignored-cancel SnapshotStore.load", async () => {
  const h = makeHarness({ maxBootstrapAttempts: 1, bootstrapTimeoutMs: 5_000 });
  let loadCalls = 0; let releaseLoad; let loadCancelSeen = false;
  h.snapshotStore.load = (options) => {
    loadCalls += 1;
    options.cancellation.onCancel(() => { loadCancelSeen = true; });
    return new Promise((resolve) => { releaseLoad = resolve; });
  };
  const runtime = new Runtime(h.config);
  const booting = runtime.bootstrap();
  const bootingRejected = assert.rejects(booting, (error) => error.error_code === "runtime_closed");
  await waitFor(() => loadCalls === 1);
  await assert.rejects(runtime.close(50), (error) => error.error_code === "close_timeout");
  await bootingRejected;
  assert.equal(loadCancelSeen, true);
  assert.equal(runtime.health().state, RuntimeState.EMPTY);
  assert.equal(runtime.health().reasonCode, "close_timeout");
  assert.equal(runtime._tasks.size, 1);
  releaseLoad(null);
  await waitFor(() => runtime._tasks.size === 0);
  await runtime.close(0);
  assert.equal(runtime.health().reasonCode, "closed");
  assert.equal(runtime._tasks.size, 0);
});

test("close waits for tasks added while closing, retains them on timeout, and converges after settle", async () => {
  const h = makeHarness();
  const runtime = new Runtime(h.config);
  let releaseFirst; let releaseLate;
  const first = new Promise((resolve) => { releaseFirst = resolve; });
  let late;
  const lateBase = new Promise((resolve) => { releaseLate = resolve; });
  late = lateBase.then(() => { runtime._tasks.delete(late); });
  runtime._tasks.add(first);
  const closing = runtime.close(0);
  runtime._tasks.add(late);
  releaseFirst();
  await assert.rejects(closing, (error) => error.error_code === "close_timeout");
  assert.equal(runtime.health().state, RuntimeState.EMPTY);
  assert.equal(runtime.health().reasonCode, "close_timeout");
  assert.equal(runtime._tasks.has(late), true);
  assert.equal(runtime._tasks.size, 1);
  releaseLate();
  await waitFor(() => runtime._tasks.size === 0);
  await runtime.close(0);
  assert.equal(runtime.health().reasonCode, "closed");
  assert.equal(runtime._tasks.size, 0);
});

test("bootstrap cancellation cascades into compareAndSave through a child token", async () => {
  const h = makeHarness({ maxBootstrapAttempts: 1, bootstrapTimeoutMs: 50 });
  let saveToken; let releaseSave;
  h.snapshotStore.compareAndSave = (_expected, _bundle, options) => {
    saveToken = options.cancellation;
    return new Promise((resolve) => { releaseSave = resolve; });
  };
  const runtime = new Runtime(h.config);
  const callerCancel = new Cancellation();
  const pending = runtime.bootstrap(callerCancel);
  await waitFor(() => saveToken !== undefined);
  assert.equal(saveToken.cancelled, false);
  callerCancel.cancel("caller-cancel");
  await assert.rejects(pending, (error) => error.error_code === "cancelled");
  assert.equal(saveToken.cancelled, true);
  assert.equal(runtime._tasks.size, 1);
  releaseSave();
  await waitFor(() => runtime._tasks.size === 0);
  await runtime.close(0);
});

test("cancelled slot waiters are removed and the next bootstrap receives the released slot", async () => {
  const h = makeHarness({ maxBootstrapAttempts: 1, refreshIntervalMs: 5, maxInFlight: 1, maxWaiters: 1 });
  let releaseRefresh;
  h.authority.refreshGate = new Promise((resolve) => { releaseRefresh = resolve; });
  const runtime = await FoundationSdk.bootstrap(h.config);
  try {
    await waitFor(() => h.authority.refreshCalls.length === 1);
    h.clock.advance(STALE_MS + 1);
    assert.equal(runtime.health().state, RuntimeState.STALE);
    const cancelledToken = new Cancellation();
    const cancelledBootstrap = runtime.bootstrap(cancelledToken);
    assert.equal(runtime._waiters, 1);
    assert.equal(runtime._slotWaiters.length, 1);
    cancelledToken.cancel("caller-cancel");
    await assert.rejects(cancelledBootstrap, (error) => error.error_code === "cancelled");
    assert.equal(runtime._waiters, 0);
    assert.equal(runtime._slotWaiters.length, 0);
    const liveBootstrap = runtime.bootstrap();
    assert.equal(runtime._waiters, 1);
    assert.equal(runtime._slotWaiters.length, 1);
    releaseRefresh();
    await Promise.race([
      liveBootstrap,
      wait(500).then(() => { throw new Error("live bootstrap did not receive the released slot"); }),
    ]);
    assert.equal(runtime.health().state, RuntimeState.READY);
    assert.equal(runtime._activeSequences, 0);
    assert.equal(runtime._waiters, 0);
    assert.equal(runtime._slotWaiters.length, 0);
  } finally {
    releaseRefresh();
    await runtime.close(0).catch(() => {});
  }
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
