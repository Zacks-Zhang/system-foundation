import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import test, { afterEach, beforeEach } from "node:test";
import { fileURLToPath } from "node:url";

import {
  PolicyMaterialConfig,
  PolicyMaterialLimits,
  PolicyRefresher,
  PolicySnapshotAuthority,
  PortBinding,
  RefreshReport,
  RuntimePolicyMaterialSource,
  RuntimeState,
  VerifiedPolicySnapshot,
} from "../../dist/index.js";
import {
  NOW,
  SCOPE,
  SERVICE_ID,
  TRUST_DOMAIN,
  WORKLOAD_ID,
  buildFixture,
  buildRuntimeHarness,
  closeAllHarnesses,
  forgeEnvelopeBundle,
  runSnapshotRecipe,
} from "../fs03-support.mjs";
import { FakeSnapshotStore } from "../support.mjs";

afterEach(async () => { await closeAllHarnesses(); });
// Freeze performance.now so sdk-core policy operation deadlines are host-load independent.
beforeEach((context) => { context.mock.method(performance, "now", () => 0); });

const repositoryRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../..");
const snapshotPath = path.join(repositoryRoot, "conformance/local_pep/vectors/snapshots.json");
const document = JSON.parse(readFileSync(snapshotPath, "utf8"));

test("the snapshot vector suite is explicit, closed and test-only", () => {
  assert.equal(document.source_id, "conformance.local_pep.snapshots.v1");
  assert.equal(document.test_only, true);
  assert.equal(document.production_trust_bundle, "UNCOVERED");
  assert.ok(document.vectors.length >= 20);
  const ids = new Set(document.vectors.map((vector) => vector.vector_id));
  assert.equal(ids.size, document.vectors.length);
});

test("every shared snapshot recipe matches the expected acceptance outcome", async () => {
  for (const vector of document.vectors) {
    const outcome = await runSnapshotRecipe(vector);
    for (const [field, value] of Object.entries(vector.expected)) {
      assert.deepEqual(outcome[field], value, `${vector.vector_id}:${field}`);
    }
  }
});

test("bootstrap publishes the SDK-local envelope and uses a closed AttestationRequest", async () => {
  const fixture = buildFixture();
  const harness = buildRuntimeHarness(fixture);
  await harness.runtime.bootstrap();
  assert.equal(harness.runtime.health().state, RuntimeState.READY);
  assert.equal(harness.runtime.health().reasonCode, "online_bootstrap_ready");
  assert.deepEqual([...harness.runtime.capabilities()], [...new Set(fixture.manifest.required_capabilities)]);
  assert.ok(harness.runtime.material !== null);
  assert.equal(harness.runtime.effectiveNow().getTime(), NOW.getTime());
  const snapshot = harness.materialSource.current();
  assert.ok(snapshot instanceof VerifiedPolicySnapshot);
  assert.equal(snapshot.snapshotId, "snap-1");
  assert.equal(snapshot.checkpoint.policyRevision, 1n);
  assert.equal(snapshot.checkpoint.rbacCompilerOwner, "rbac_fs03");
  assert.equal(snapshot.checkpoint.rbacCompilerVersion, "rbac-to-policy.v1");
  assert.equal(snapshot.effectiveNow().getTime(), NOW.getTime());
  assert.equal(snapshot.materials().policy_attestation_id, snapshot.attestationId);

  const request = harness.source.attestRequests[0];
  assert.deepEqual(Object.keys(request).sort(), [
    "contract_version", "known_content_digest", "nonce", "request_id", "schema", "snapshot_id", "workload_id",
  ]);
  assert.equal(request.snapshot_id, "snap-1");
  assert.equal(request.workload_id, WORKLOAD_ID);
  assert.equal(request.known_content_digest, fixture.head.snapshot_digest);
  const wireBootstrap = harness.source.bootstrapRequests[0];
  assert.deepEqual(Object.keys(wireBootstrap).sort(), [
    "contract_version", "nonce", "request_id", "schema", "snapshot_scope", "trust_pin", "workload_id",
  ]);
  assert.deepEqual(wireBootstrap.snapshot_scope, SCOPE);
  const envelope = JSON.parse(Buffer.from(harness.store.bundle.snapshotBytes).toString("utf8"));
  assert.deepEqual(Object.keys(envelope).sort(), [
    "policy_recovery_checkpoint", "schema", "sdk_version", "snapshot_content", "snapshot_head",
  ]);
  assert.equal(envelope.schema, "omni.foundation.sdk-policy-material-envelope.v1");
  assert.equal(envelope.policy_attestation, undefined);
  assert.equal(harness.store.bundle.snapshotDigest !== harness.store.bundle.watermark.digest, false);
  await harness.refresher.close(100);
});

test("same-revision refresh obtains a new attestation without changing the envelope", async () => {
  const fixture = buildFixture();
  const harness = buildRuntimeHarness(fixture);
  await harness.runtime.bootstrap();
  const first = harness.materialSource.current();
  const report = await harness.refresher.refreshNow("unit-refresh");
  assert.ok(report instanceof RefreshReport);
  assert.equal(report.outcome, "PUBLISHED");
  assert.equal(report.reason, "unit-refresh");
  assert.equal(report.errorCode, null);
  const second = harness.materialSource.current();
  assert.notEqual(second.attestationId, first.attestationId);
  assert.ok(second.issuedAt.getTime() > first.issuedAt.getTime());
  assert.equal(second.envelopeDigest, first.envelopeDigest);
  assert.equal(harness.source.attestRequests.length, 2);
  const [one, two] = harness.source.attestRequests;
  assert.notEqual(one.request_id, two.request_id);
  assert.notEqual(one.nonce, two.nonce);
  assert.deepEqual(harness.source.snapshotRequests, []);
  await harness.refresher.close(100);
});

test("restart requires a fresh online attestation and persisted material is never ready", async () => {
  const fixture = buildFixture();
  const store = new FakeSnapshotStore(harnessBinding());
  const first = buildRuntimeHarness(fixture, { store });
  await first.runtime.bootstrap();
  const persisted = store.bundle;
  await first.refresher.close(100);

  const second = buildRuntimeHarness(fixture, { store });
  assert.equal(second.runtime.health().state, RuntimeState.EMPTY);
  assert.equal(second.runtime.health().readiness, false);
  assert.equal(second.materialSource.current(), null);
  second.source.bootstrapOutcomes.push(new (await import("@foundation/sdk-core")).ContractError("unavailable", "control plane unreachable"));
  await assert.rejects(second.runtime.bootstrap());
  assert.equal(second.runtime.health().state, RuntimeState.STALE);
  assert.equal(second.materialSource.current(), null);

  fixture.clock.advance(1_000);
  const third = buildRuntimeHarness(fixture, { store });
  await third.runtime.bootstrap();
  assert.equal(third.runtime.health().state, RuntimeState.READY);
  const snapshot = third.materialSource.current();
  assert.notEqual(snapshot.attestationId, persisted.attestationId);
  await third.refresher.close(100);
});

test("corrupted and unsupported SDK-local envelopes fail closed", async () => {
  const fixture = buildFixture();
  const base = buildRuntimeHarness(fixture);
  await base.runtime.bootstrap();
  const envelope = base.store.bundle.snapshotBytes;
  await base.refresher.close(100);
  const corrupted = new Uint8Array(envelope);
  corrupted[Math.floor(corrupted.length / 2)] ^= 0xff;
  const unsupported = Buffer.from(Buffer.from(envelope).toString("utf8").replace("envelope.v1", "envelope.v9"), "utf8");
  for (const bytes of [corrupted, new Uint8Array(unsupported)]) {
    const store = new FakeSnapshotStore(harnessBinding());
    store.bundle = forgeEnvelopeBundle(fixture, bytes);
    const harness = buildRuntimeHarness(fixture, { store });
    await assert.rejects(harness.runtime.bootstrap(), (error) => String(error.error_code) === "persistent_state_conflict");
  }
});

test("the material configuration stays separate from SdkConfig", () => {
  const fixture = buildFixture();
  const harness = buildRuntimeHarness(fixture);
  assert.ok(harness.materialConfig instanceof PolicyMaterialConfig);
  assert.ok(harness.materialConfig.limits instanceof PolicyMaterialLimits);
  assert.ok(harness.authority instanceof PolicySnapshotAuthority);
  assert.ok(harness.materialSource instanceof RuntimePolicyMaterialSource);
  assert.ok(harness.refresher instanceof PolicyRefresher);
  assert.equal(Object.hasOwn(harness.runtime.config, "snapshotScope"), false);
  assert.equal(harness.materialConfig.trustDomain, TRUST_DOMAIN);
  assert.equal(harness.materialConfig.serviceId, SERVICE_ID);
  assert.equal(harness.materialConfig.workloadId, WORKLOAD_ID);
  assert.deepEqual(harness.materialConfig.snapshotScope, SCOPE);
});

function harnessBinding() {
  return new PortBinding(TRUST_DOMAIN, SERVICE_ID, WORKLOAD_ID);
}
