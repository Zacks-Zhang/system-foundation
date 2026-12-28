import test from "node:test";
import assert from "node:assert/strict";

import { Cancellation, Deadline, HttpLimits, HttpRequest, EndpointPurpose, ReplayDisposition,
  SnapshotWatermark, validateReplayArguments, consumeReplayOnce, ensureWatermarkNotLower,
  validateHttpExchange, HttpStageTimings, HttpResponse, callHttpTransport, signWithKeyProvider,
  KeyPurpose } from "../../dist/index.js";
import { makeHarness, cloneWatermark } from "../support.mjs";

function errCode(fn) { try { fn(); } catch (e) { return e.error_code; } assert.fail("expected error"); }

test("snapshot watermark regression and same-position conflict fail closed", () => {
  const h = makeHarness(); const v = new SnapshotWatermark({ policyRevision: 1, policyHeadRevision: 1, identityRevision: 1, identityEpoch: 1, trustRevision: 1, trustEpoch: 1, registrationRevision: 1, revocationOrdinal: 1, digest: "sha256:" + "a".repeat(64) });
  assert.equal(errCode(() => ensureWatermarkNotLower(v, cloneWatermark(v, { policyRevision: 0 }))), "revision_conflict");
  assert.equal(errCode(() => ensureWatermarkNotLower(v, cloneWatermark(v, { digest: "sha256:" + "b".repeat(64) }))), "integrity_error");
  ensureWatermarkNotLower(v, cloneWatermark(v, { policyRevision: 2 }));
});

test("replay arguments and dispositions fail closed", async () => {
  const h = makeHarness();
  assert.equal(errCode(() => validateReplayArguments("Bad", "k", "sha256:" + "a".repeat(64), 1000)), "invalid_request");
  assert.equal(errCode(() => validateReplayArguments("ns", "", "sha256:" + "a".repeat(64), 1000)), "invalid_request");
  assert.equal(errCode(() => validateReplayArguments("ns", "k", "bad", 1000)), "invalid_request");
  assert.equal(errCode(() => validateReplayArguments("ns", "k", "sha256:" + "a".repeat(64), 0)), "invalid_request");
  const deadline = Deadline.fromTimeoutMs(1000, { monotonicNowNs: h.clock.mono }); const cancellation = new Cancellation();
  const base = { expectedBinding: h.binding, namespace: "ns", key: "k", bindingDigest: "sha256:" + "a".repeat(64), ttlMs: 1000, clock: h.clock, deadline, cancellation };
  assert.equal(await consumeReplayOnce(h.replayStore, base), ReplayDisposition.NEW);
  h.replayStore.disposition = ReplayDisposition.REPLAY;
  await assert.rejects(consumeReplayOnce(h.replayStore, base), (e) => e.error_code === "replay_detected");
  h.replayStore.disposition = ReplayDisposition.CONFLICT;
  await assert.rejects(consumeReplayOnce(h.replayStore, base), (e) => e.error_code === "replay_conflict");
});

test("HTTP exchange validates stage budgets and response size", async () => {
  const h = makeHarness();
  const limits = new HttpLimits(50, 100, 100, 100, 300, 1_000_000, 1_000_000);
  const request = new HttpRequest(EndpointPurpose.SNAPSHOT, "GET", "https://core.example.test/x", [], new Uint8Array([1]));
  const response = new HttpResponse(200, [], new Uint8Array([123, 125]), new HttpStageTimings(0, 1, 1, 1, 3));
  validateHttpExchange(request, limits, response, { startedMonotonicNs: 0, finishedMonotonicNs: 1_000_000 });
  assert.equal(errCode(() => validateHttpExchange(request, limits, response, { startedMonotonicNs: 2, finishedMonotonicNs: 1 })), "clock_regression");
  const bad = new HttpResponse(200, [], new Uint8Array(1_000_001), new HttpStageTimings(0, 1, 1, 1, 3));
  assert.equal(errCode(() => validateHttpExchange(request, limits, bad, { startedMonotonicNs: 0, finishedMonotonicNs: 1 })), "limit_exceeded");
  const deadline = Deadline.fromTimeoutMs(1000, { monotonicNowNs: h.clock.mono });
  const got = await callHttpTransport(h.httpTransport, request, limits, { clock: h.clock, deadline, cancellation: new Cancellation() });
  assert.equal(got.status, 200);
});

test("key provider signing is purpose limited and returns verified shapes", async () => {
  const h = makeHarness();
  const deadline = Deadline.fromTimeoutMs(1000, { monotonicNowNs: h.clock.mono });
  const out = await signWithKeyProvider(h.keyProvider, "key_1", new Uint8Array([1]), KeyPurpose.CONTEXT_ENVELOPE, { clock: h.clock, deadline, cancellation: new Cancellation() });
  assert.equal(out.keyRef, "key_1");
  await assert.rejects(signWithKeyProvider(h.keyProvider, "key_1", new Uint8Array([1]), KeyPurpose.AUDIT_RECORD, { clock: h.clock, deadline, cancellation: new Cancellation() }), (e) => e.error_code === "forbidden");
});

test("Deadline enforces total nanosecond remainder and cancellation", () => {
  const d = Deadline.fromTimeoutMs(300, { monotonicNowNs: 1_000_000n });
  assert.equal(d.remainingNs(1_000_000n), 300_000_000n);
  const c = new Cancellation(); d.ensureOpen(1_000_000n, c);
  assert.equal(errCode(() => d.ensureOpen(301_000_000n, c)), "timeout");
  c.cancel("test"); assert.equal(errCode(() => d.ensureOpen(1n, c)), "cancelled");
});
