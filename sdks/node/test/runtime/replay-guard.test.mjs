import assert from "node:assert/strict";
import test from "node:test";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import {
  canonicalize,
  effectiveActionDigest,
  signContextEnvelope,
  verifyContextEnvelope,
} from "@foundation/sdk-core";
import {
  Cancellation,
  ContractError,
  Deadline,
  PortBinding,
  ReplayGuard,
  ReplayReceipt,
  TrustBundleMaterial,
} from "../../dist/index.js";
import {
  CORE_FIXTURES,
  FaultingReplayStore,
  FileReplayStore,
  ManualClock,
  SERVICE_ID,
  TEST_NOW,
  TRACEPARENT,
  TRUST_DOMAIN,
  WORKLOAD_AUDIENCE,
  WORKLOAD_ID,
  WORKLOAD_ISSUER,
  buildRuntimeFs02,
  expectContractError,
  expectContractErrorAsync,
  vectorAcceptInput,
  vectorAcceptPayload,
  verifyActorFixtureWithRuntimeTrust,
} from "../fs02-support.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const supportUrl = pathToFileURL(path.resolve(here, "..", "fs02-support.mjs")).href;
const distUrl = pathToFileURL(path.resolve(here, "..", "..", "dist", "index.js")).href;
const NOW_SECONDS = Math.floor(TEST_NOW.getTime() / 1000);
const REPLAY_NAMESPACE = "context_envelope_jti";

const trust = buildRuntimeFs02();
const accepted = vectorAcceptInput();
const acceptedPayload = vectorAcceptPayload();
const trustMaterial = new TrustBundleMaterial(trust.bundle, { effectiveNow: TEST_NOW });
const BINDING = new PortBinding(TRUST_DOMAIN, SERVICE_ID, WORKLOAD_ID);

function effectiveActionFor(category) {
  const base = structuredClone(accepted.effective_action);
  base.declared_category = category;
  base.effective_category = category;
  base.effective_max_stale_ms = category === "LOCAL_READ" ? 120000 : 0;
  base.action_descriptor_digest = "sha256:" + "0".repeat(64);
  base.action_descriptor_digest = effectiveActionDigest(base);
  return base;
}

function buildContext({
  category = "LOCAL_READ",
  effectiveCategory = category,
  freshnessClass = category,
  jti = "jti_" + "1".repeat(32),
  notAfter = "2026-01-01T00:00:30.000Z",
  exp = NOW_SECONDS + 40,
  binding = acceptedPayload.request_binding,
  actor = acceptedPayload.actor,
  assertionDigest = null,
} = {}) {
  const effectiveAction = effectiveActionFor(effectiveCategory);
  const scope = structuredClone(acceptedPayload.authorization_scope);
  scope.effective_freshness_class = freshnessClass;
  scope.approval_required = effectiveCategory === "CRITICAL_APPROVAL" || freshnessClass === "CRITICAL_APPROVAL";
  scope.not_after = notAfter;
  scope.parent_scope_digest = null;
  const payload = structuredClone(acceptedPayload);
  payload.iss = WORKLOAD_ISSUER;
  payload.sub = WORKLOAD_ID;
  payload.aud = [WORKLOAD_AUDIENCE];
  payload.iat = NOW_SECONDS;
  payload.nbf = NOW_SECONDS;
  payload.exp = exp;
  payload.not_after = notAfter;
  payload.jti = jti;
  payload.actor = structuredClone(actor);
  payload.assertion_digest = assertionDigest;
  payload.authorization_scope = scope;
  payload.request_binding = structuredClone(binding);
  payload.policy_revision = "12";
  payload.trust_revision = "13";
  payload.identity_revision = "11";
  payload.fence_epoch = null;
  payload.hop = 0;
  payload.parent_envelope_digest = null;
  payload.traceparent = TRACEPARENT;
  payload.extensions = {};
  const jws = signContextEnvelope(payload, { privateKeyJwk: trust.workloadKey.privateJwk, kid: trust.workloadKey.kid });
  const verified = verifyContextEnvelope(jws, {
    trustView: trustMaterial.contextEnvelopeTrustView(WORKLOAD_AUDIENCE),
    effectiveAction,
    resourceDescriptor: accepted.resource_descriptor,
    declaredFields: accepted.declared_fields,
    expectedIssuer: WORKLOAD_ISSUER,
    expectedWorkloadId: WORKLOAD_ID,
    expectedAudience: WORKLOAD_AUDIENCE,
    effectiveNow: TEST_NOW,
    expectedResourceInstanceDigest: accepted.expected_resource_instance_digest,
  });
  return { jws, verified, payload };
}

async function endUserActorContext() {
  const fixture = verifyActorFixtureWithRuntimeTrust(trust);
  const identity = await fixture.verifier.verify(fixture.credential, fixture.expectation, {
    deadline: new Deadline(10_000_000_000n + 60_000_000_000n),
    cancellation: new Cancellation(),
  });
  return { actor: identity.actorContext, assertionDigest: identity.assertionReference.assertion_digest };
}

function expectedOwnerKey(iss, aud, jti) {
  const domain = Buffer.from("omni.foundation.replay-owner.v1", "utf8");
  const input = Buffer.concat([domain, Buffer.from([0]), Buffer.from(canonicalize([iss, aud, jti]))]);
  return "omni.foundation.replay-owner.v1:" + createHash("sha256").update(input).digest("base64url");
}

function tempDir() {
  return mkdtempSync(path.join(os.tmpdir(), "fs02-replay-"));
}

function consumeOptions(clock, overrides = {}) {
  return {
    effectiveNow: TEST_NOW,
    deadline: new Deadline(clock.monotonic() + 60_000_000_000n),
    cancellation: new Cancellation(),
    ...overrides,
  };
}

test("ReplayGuard validates store binding and configuration", () => {
  const dir = tempDir();
  try {
    const clock = new ManualClock(TEST_NOW);
    const store = new FileReplayStore(BINDING, dir);
    const otherBinding = new PortBinding("trust_other", SERVICE_ID, WORKLOAD_ID);
    expectContractError(() => new ReplayGuard(new FileReplayStore(otherBinding, dir), { binding: BINDING, clock }), "invalid_request");
    expectContractError(() => new ReplayGuard({}, { binding: BINDING, clock }), "invalid_configuration");
    expectContractError(() => new ReplayGuard(store, { binding: "binding", clock }), "invalid_request");
    expectContractError(() => new ReplayGuard(store, { binding: BINDING, clock: {} }), "invalid_configuration");
    const guard = new ReplayGuard(store, { binding: BINDING, clock });
    assert.equal(Object.isFrozen(guard), true);
    assert.equal("bypass" in guard, false);
    assert.equal("skip" in guard, false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("ReplayGuard consumes LOCAL_READ/LOCAL_WRITE/FRESH/CRITICAL with the fixed owner key and receipt", async () => {
  for (const category of ["LOCAL_READ", "LOCAL_WRITE", "FRESH_SENSITIVE", "CRITICAL_APPROVAL"]) {
    const dir = tempDir();
    try {
      const clock = new ManualClock(TEST_NOW);
      const store = new FileReplayStore(BINDING, dir);
      const guard = new ReplayGuard(store, { binding: BINDING, clock });
      const context = buildContext({ category, jti: `jti_${category.toLowerCase().replaceAll("_", "")}`.slice(0, 36) });
      const receipt = await guard.consume(context.verified, context.payload.request_binding, consumeOptions(clock));
      assert.ok(receipt instanceof ReplayReceipt);
      assert.equal(Object.isFrozen(receipt), true);
      assert.equal(receipt.iss, WORKLOAD_ISSUER);
      assert.equal(receipt.aud, WORKLOAD_AUDIENCE);
      assert.equal(receipt.jti, context.payload.jti);
      assert.equal(receipt.request_binding_digest, context.verified.requestBindingDigest);
      assert.equal(receipt.first_consumed_at, TEST_NOW.toISOString());
      const expiresAt = new Date(context.payload.exp * 1000);
      assert.equal(receipt.expires_at, expiresAt.toISOString());
      assert.equal(receipt.retain_until, new Date(expiresAt.getTime() + 120000).toISOString());
      assert.equal(store.calls, 1);
      const call = store.history[0];
      assert.equal(call.namespace, REPLAY_NAMESPACE);
      assert.equal(call.key, expectedOwnerKey(WORKLOAD_ISSUER, WORKLOAD_AUDIENCE, context.payload.jti));
      assert.ok(call.key.length <= 512 && !call.key.includes("\u0000"));
      assert.equal(call.bindingDigest, context.verified.requestBindingDigest);
      assert.equal(call.ttlMs, expiresAt.getTime() - TEST_NOW.getTime() + 120000);
      // Same context again is a replay.
      await expectContractErrorAsync(() => guard.consume(context.verified, context.payload.request_binding, consumeOptions(clock)), "replay_detected");
      assert.equal(store.calls, 2);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

test("ReplayGuard PUBLIC_NONSECURITY is exempt only when every verified fact matches", async () => {
  const dir = tempDir();
  try {
    const clock = new ManualClock(TEST_NOW);
    const store = new FileReplayStore(BINDING, dir);
    const guard = new ReplayGuard(store, { binding: BINDING, clock });
    const publicContext = buildContext({ category: "PUBLIC_NONSECURITY", jti: "jti_public_nonsecurity" });
    const omitted = await guard.consume(publicContext.verified, publicContext.payload.request_binding, consumeOptions(clock));
    assert.equal(omitted, null);
    assert.equal(store.calls, 0);

    // PUBLIC effective action but LOCAL_READ scope freshness still consumes.
    const localScope = buildContext({
      category: "PUBLIC_NONSECURITY", effectiveCategory: "PUBLIC_NONSECURITY", freshnessClass: "LOCAL_READ", jti: "jti_public_local_scope",
    });
    const localReceipt = await guard.consume(localScope.verified, localScope.payload.request_binding, consumeOptions(clock));
    assert.ok(localReceipt instanceof ReplayReceipt);
    assert.equal(store.calls, 1);

    // PUBLIC scope/effective but an END_USER actor with session and assertion reference must consume.
    const endUser = await endUserActorContext();
    const endUserContext = buildContext({
      category: "PUBLIC_NONSECURITY",
      jti: "jti_public_end_user",
      actor: endUser.actor,
      assertionDigest: endUser.assertionDigest,
    });
    const endUserReceipt = await guard.consume(endUserContext.verified, endUserContext.payload.request_binding, consumeOptions(clock));
    assert.ok(endUserReceipt instanceof ReplayReceipt);
    assert.equal(store.calls, 2);

    // A caller cannot smuggle an exemption switch through extra options.
    const local = buildContext({ category: "LOCAL_READ", jti: "jti_local_bypass_attempt" });
    const receipt = await guard.consume(local.verified, local.payload.request_binding, consumeOptions(clock, { bypass: true, skipReplay: true, exemption: true }));
    assert.ok(receipt instanceof ReplayReceipt);
    assert.equal(store.calls, 3);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("ReplayGuard reports replay_conflict and context_mismatch for binding differences", async () => {
  const dir = tempDir();
  try {
    const clock = new ManualClock(TEST_NOW);
    const store = new FileReplayStore(BINDING, dir);
    const guard = new ReplayGuard(store, { binding: BINDING, clock });
    const first = buildContext({ jti: "jti_conflict_one" });
    const secondBinding = { ...acceptedPayload.request_binding, uri: "https://api.example.test/v1/documents?z=1&a=3" };
    const second = buildContext({ jti: "jti_conflict_one", binding: secondBinding });
    assert.notEqual(first.verified.requestBindingDigest, second.verified.requestBindingDigest);

    await guard.consume(first.verified, first.payload.request_binding, consumeOptions(clock));
    await expectContractErrorAsync(
      () => guard.consume(second.verified, second.payload.request_binding, consumeOptions(clock)),
      "replay_conflict",
    );
    const wrongBinding = { ...first.payload.request_binding, body_digest: "sha256:" + "9".repeat(64) };
    const before = store.calls;
    await expectContractErrorAsync(
      () => guard.consume(first.verified, wrongBinding, consumeOptions(clock)),
      "context_mismatch",
    );
    assert.equal(store.calls, before);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("ReplayGuard rejects forged contexts and never calls the store before provenance checks", async () => {
  const dir = tempDir();
  try {
    const clock = new ManualClock(TEST_NOW);
    const store = new FileReplayStore(BINDING, dir);
    const guard = new ReplayGuard(store, { binding: BINDING, clock });
    const context = buildContext({ jti: "jti_forged_check" });
    const forged = { ...context.verified };
    await expectContractErrorAsync(
      () => guard.consume(forged, context.payload.request_binding, consumeOptions(clock)),
      "invalid_request",
    );
    await expectContractErrorAsync(
      () => guard.consume({ payload: context.payload }, context.payload.request_binding, consumeOptions(clock)),
      "invalid_request",
    );
    await expectContractErrorAsync(
      () => guard.consume(context.verified, context.payload, consumeOptions(clock)),
      "invalid_request",
    );
    assert.equal(store.calls, 0);
    void ContractError;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("ReplayGuard enforces expiry, not_after and nbf boundaries", async () => {
  const dir = tempDir();
  try {
    const clock = new ManualClock(TEST_NOW);
    const store = new FileReplayStore(BINDING, dir);
    const guard = new ReplayGuard(store, { binding: BINDING, clock });
    const context = buildContext({ jti: "jti_time_checks" });
    await expectContractErrorAsync(
      () => guard.consume(context.verified, context.payload.request_binding, consumeOptions(clock, { effectiveNow: new Date(context.payload.exp * 1000) })),
      "unauthenticated",
    );
    await expectContractErrorAsync(
      () => guard.consume(context.verified, context.payload.request_binding, consumeOptions(clock, { effectiveNow: new Date("2026-01-01T00:00:30.000Z") })),
      "forbidden",
    );
    await expectContractErrorAsync(
      () => guard.consume(context.verified, context.payload.request_binding, consumeOptions(clock, { effectiveNow: new Date(TEST_NOW.getTime() - 1000) })),
      "unauthenticated",
    );
    assert.equal(store.calls, 0);
    const ok = await guard.consume(context.verified, context.payload.request_binding, consumeOptions(clock, {
      effectiveNow: new Date("2026-01-01T00:00:29.999Z"),
    }));
    assert.ok(ok instanceof ReplayReceipt);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("ReplayGuard survives restarts and two instances through a shared persistent store", async () => {
  const dir = tempDir();
  try {
    const clock = new ManualClock(TEST_NOW);
    const contextA = buildContext({ jti: "jti_restart_a" });
    const guard1 = new ReplayGuard(new FileReplayStore(BINDING, dir), { binding: BINDING, clock });
    const first = await guard1.consume(contextA.verified, contextA.payload.request_binding, consumeOptions(clock));
    assert.ok(first instanceof ReplayReceipt);
    // A fresh store adapter and guard instance simulate another instance or restart.
    const guard2 = new ReplayGuard(new FileReplayStore(BINDING, dir), { binding: BINDING, clock });
    await expectContractErrorAsync(
      () => guard2.consume(contextA.verified, contextA.payload.request_binding, consumeOptions(clock)),
      "replay_detected",
    );
    const contextB = buildContext({ jti: "jti_restart_b" });
    const second = await guard2.consume(contextB.verified, contextB.payload.request_binding, consumeOptions(clock));
    assert.ok(second instanceof ReplayReceipt);
    await expectContractErrorAsync(
      () => guard1.consume(contextB.verified, contextB.payload.request_binding, consumeOptions(clock)),
      "replay_detected",
    );
    // Three instances all race for one fresh owner key: exactly one NEW.
    const contextC = buildContext({ jti: "jti_restart_race" });
    const guards = [guard1, guard2, new ReplayGuard(new FileReplayStore(BINDING, dir), { binding: BINDING, clock })];
    const outcomes = await Promise.allSettled(guards.map((guard) => guard.consume(contextC.verified, contextC.payload.request_binding, consumeOptions(clock))));
    const fulfilled = outcomes.filter((outcome) => outcome.status === "fulfilled");
    const rejected = outcomes.filter((outcome) => outcome.status === "rejected");
    assert.equal(fulfilled.length, 1);
    assert.equal(rejected.length, 2);
    for (const outcome of rejected) assert.equal(outcome.reason.error_code, "replay_detected");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("ReplayGuard persists across processes through the shared file store", async () => {
  const dir = tempDir();
  try {
    const clock = new ManualClock(TEST_NOW);
    const store = new FileReplayStore(BINDING, dir);
    const guard = new ReplayGuard(store, { binding: BINDING, clock });
    const context = buildContext({ jti: "jti_cross_process" });
    const receipt = await guard.consume(context.verified, context.payload.request_binding, consumeOptions(clock));
    assert.ok(receipt instanceof ReplayReceipt);
    const key = expectedOwnerKey(WORKLOAD_ISSUER, WORKLOAD_AUDIENCE, context.payload.jti);
    const script = `
import { FileReplayStore } from ${JSON.stringify(supportUrl)};
import { PortBinding } from ${JSON.stringify(distUrl)};
const [dir, namespace, key, bindingDigest, ttl, trustDomain, serviceId, workloadId] = process.argv.slice(1);
const store = new FileReplayStore(new PortBinding(trustDomain, serviceId, workloadId), dir);
const disposition = await store.consume(namespace, key, bindingDigest, Number(ttl), {});
console.log(JSON.stringify({ disposition }));
`;
    const childReplay = JSON.parse(execFileSync(process.execPath, [
      "--input-type=module", "-e", script, dir, REPLAY_NAMESPACE, key, context.verified.requestBindingDigest,
      "120000", TRUST_DOMAIN, SERVICE_ID, WORKLOAD_ID,
    ], { encoding: "utf8" }).trim());
    assert.equal(childReplay.disposition, "replay");

    // Child creates a fresh owner key; the parent-side guard sees the consumption.
    const freshKey = expectedOwnerKey(WORKLOAD_ISSUER, WORKLOAD_AUDIENCE, "jti_child_process_new");
    const childNew = JSON.parse(execFileSync(process.execPath, [
      "--input-type=module", "-e", script, dir, REPLAY_NAMESPACE, freshKey, context.verified.requestBindingDigest,
      "120000", TRUST_DOMAIN, SERVICE_ID, WORKLOAD_ID,
    ], { encoding: "utf8" }).trim());
    assert.equal(childNew.disposition, "new");
    const parentDisposition = await store.consume(REPLAY_NAMESPACE, freshKey, context.verified.requestBindingDigest, 120000, {});
    assert.equal(parentDisposition, "replay");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("ReplayGuard maps store faults, cancellation, deadline and clock regression fail-closed", async () => {
  const dir = tempDir();
  try {
    const clock = new ManualClock(TEST_NOW);
    const inner = new FileReplayStore(BINDING, dir);
    const store = new FaultingReplayStore(inner);
    const guard = new ReplayGuard(store, { binding: BINDING, clock });
    const context = buildContext({ jti: "jti_faults" });
    const call = (opts = {}) => guard.consume(context.verified, context.payload.request_binding, consumeOptions(clock, opts));

    store.behavior = "error";
    await expectContractErrorAsync(() => call(), "unavailable");
    store.behavior = "timeout";
    await expectContractErrorAsync(() => call(), "timeout");
    store.behavior = "unavailable";
    await expectContractErrorAsync(() => call(), "unavailable");
    store.behavior = "cancelled";
    await expectContractErrorAsync(() => call(), "cancelled");
    store.behavior = (innerStore, namespace, key, bindingDigest, ttlMs, options) => {
      options.cancellation.cancel("caller cancelled");
      throw new Error("aborted");
    };
    await expectContractErrorAsync(() => call(), "cancelled");
    store.behavior = (_inner, namespace, key, bindingDigest, ttlMs, options) => inner.consume(namespace, key, bindingDigest, ttlMs, options);
    // Deadline already expired before the port call.
    const expiredDeadline = new Deadline(clock.monotonic() - 1n);
    await expectContractErrorAsync(() => call({ deadline: expiredDeadline }), "timeout");
    const cancelled = new Cancellation();
    cancelled.cancel("pre");
    await expectContractErrorAsync(() => call({ cancellation: cancelled }), "cancelled");

    // Deadline expires while the store call is in flight (clock advances).
    store.behavior = async (innerStore, namespace, key, bindingDigest, ttlMs, options) => {
      clock.advance(90_000);
      return innerStore.consume(namespace, key, bindingDigest, ttlMs, options);
    };
    await expectContractErrorAsync(() => call(), "timeout");
    clock.wall = new Date(TEST_NOW.getTime());
    clock.mono = 10_000_000_000n;

    // Monotonic clock moves backwards during the store call.
    store.behavior = async (innerStore, namespace, key, bindingDigest, ttlMs, options) => {
      clock.monotonicBack(1_000);
      return innerStore.consume(namespace, key, bindingDigest, ttlMs, options);
    };
    await expectContractErrorAsync(() => call(), "clock_regression");
    clock.mono = 10_000_000_000n;

    // Unknown disposition is an integrity error.
    store.behavior = () => "mystery";
    await expectContractErrorAsync(() => call({ effectiveNow: TEST_NOW }), "integrity_error");

    // A healthy store still completes a fresh consumption afterwards.
    store.behavior = null;
    const healthy = buildContext({ jti: "jti_faults_healthy" });
    const receipt = await guard.consume(healthy.verified, healthy.payload.request_binding, consumeOptions(clock));
    assert.ok(receipt instanceof ReplayReceipt);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
