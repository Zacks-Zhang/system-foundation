import assert from "node:assert/strict";
import test from "node:test";

import { TrustBundleMaterial } from "../../dist/index.js";
import { validateBootstrapPin, validateTrustBundle } from "@foundation/sdk-core";
import {
  ACTOR_AUDIENCE,
  ACTOR_ISSUER,
  CORE_FIXTURES,
  TEST_NOW,
  WORKLOAD_AUDIENCE,
  WORKLOAD_ISSUER,
  buildRuntimeFs02,
  buildTrustBundle,
  ed25519Key,
  expectContractError,
  issuerTrustDescriptor,
  keyDescriptor,
  trustPinFor,
} from "../fs02-support.mjs";

function fixtureMaterial() {
  return new TrustBundleMaterial(CORE_FIXTURES.trust_bundle, { effectiveNow: TEST_NOW });
}

function expectCode(action, code) {
  return expectContractError(action, code);
}

function expectUnauthenticated(action) {
  expectCode(action, "unauthenticated");
}

test("fixture TrustBundle material reuses validateTrustBundle and BootstrapTrustPin", () => {
  const material = fixtureMaterial();
  const bundle = material.trustBundle;
  assert.equal(bundle.trust_domain, "trust_fs02");
  assert.equal(material.effectiveNow.toISOString(), TEST_NOW.toISOString());
  assert.equal(Object.isFrozen(bundle), true);
  const validated = validateTrustBundle(CORE_FIXTURES.trust_bundle, { effectiveNow: TEST_NOW });
  assert.equal(validated.digest, bundle.content_digest);
  const pinned = validateBootstrapPin(CORE_FIXTURES.bootstrap_trust_pin, {
    trustBundle: CORE_FIXTURES.trust_bundle,
    effectiveNow: TEST_NOW,
  });
  assert.equal(pinned.verifiedKid, CORE_FIXTURES.trust_bundle_keys.content_kid);
});

test("ActorAssertion and ContextEnvelope trust views resolve active and retiring keys", () => {
  const material = fixtureMaterial();
  const keys = CORE_FIXTURES.trust_bundle_keys;
  const actorKey = material.getActorAssertionKey(keys.actor_kid, { issuer: ACTOR_ISSUER, effectiveNow: TEST_NOW });
  assert.deepEqual(Object.keys(actorKey).sort(), ["crv", "kty", "x"]);
  assert.equal(actorKey.kty, "OKP");
  const retiringActor = material.getActorAssertionKey(keys.actor_retiring_kid, { issuer: ACTOR_ISSUER, effectiveNow: TEST_NOW });
  assert.equal(retiringActor.crv, "Ed25519");

  const contextView = material.contextEnvelopeTrustView(WORKLOAD_AUDIENCE);
  const workloadKey = contextView.getContextEnvelopeKey(keys.workload_kid, {
    issuer: WORKLOAD_ISSUER, workloadId: "workload-document", effectiveNow: TEST_NOW,
  });
  assert.equal(workloadKey.kty, "OKP");
  const retiringWorkload = contextView.getContextEnvelopeKey(keys.workload_retiring_kid, {
    issuer: WORKLOAD_ISSUER, workloadId: "workload-document", effectiveNow: TEST_NOW,
  });
  assert.equal(retiringWorkload.crv, "Ed25519");

  const scope = material.validateActorAssertionExpectation({
    issuer: ACTOR_ISSUER,
    expectedAudiences: [ACTOR_AUDIENCE],
    effectiveNow: TEST_NOW,
  });
  assert.deepEqual([...scope.allowedActorKinds], ["END_USER"]);
  material.ensureActorKindAllowed(ACTOR_ISSUER, "END_USER", TEST_NOW);

  const reference = CORE_FIXTURES.actor_assertion.expected.reference;
  material.verifyAssertionReference(reference, { actorKind: "END_USER", effectiveNow: TEST_NOW });
  material.assertSigningKey({
    kid: keys.workload_kid,
    issuer: WORKLOAD_ISSUER,
    workloadId: "workload-document",
    expectedAudience: WORKLOAD_AUDIENCE,
    thumbprint: keys.workload_key_thumbprint,
    effectiveNow: TEST_NOW,
  });
  // NEXT audience is also allowed by issuer trust and uses the same workload key.
  material.assertSigningKey({
    kid: keys.workload_kid,
    issuer: WORKLOAD_ISSUER,
    workloadId: "workload-document",
    expectedAudience: "https://next.example.test",
    thumbprint: keys.workload_key_thumbprint,
    effectiveNow: TEST_NOW,
  });
});

test("trust views re-validate the bundle window and max_stale on every use", () => {
  const material = fixtureMaterial();
  const keys = CORE_FIXTURES.trust_bundle_keys;
  // age 120s < 300s and still inside the [not_before, valid_until) window.
  material.getActorAssertionKey(keys.actor_kid, { issuer: ACTOR_ISSUER, effectiveNow: new Date("2026-01-01T00:02:00.000Z") });
  // age == max_stale_ms (300s) is rejected by the frozen validator.
  expectCode(
    () => material.getActorAssertionKey(keys.actor_kid, { issuer: ACTOR_ISSUER, effectiveNow: new Date("2026-01-01T00:05:00.000Z") }),
    "snapshot_stale",
  );
  expectCode(
    () => material.getActorAssertionKey(keys.actor_kid, { issuer: ACTOR_ISSUER, effectiveNow: new Date("2026-01-01T01:00:00.000Z") }),
    "snapshot_stale",
  );
  expectCode(
    () => material.getActorAssertionKey(keys.actor_kid, { issuer: ACTOR_ISSUER, effectiveNow: new Date("2025-12-31T23:59:59.000Z") }),
    "snapshot_stale",
  );
  expectCode(
    () => new TrustBundleMaterial(CORE_FIXTURES.trust_bundle, { effectiveNow: new Date("2026-01-01T00:05:00.000Z") }),
    "snapshot_stale",
  );
});

test("trust view rejects unknown, cross-issuer, wrong-usage, disabled, expired and revoked trust state", () => {
  const material = fixtureMaterial();
  const keys = CORE_FIXTURES.trust_bundle_keys;

  expectUnauthenticated(() => material.getActorAssertionKey("missing-kid", { issuer: ACTOR_ISSUER, effectiveNow: TEST_NOW }));
  expectUnauthenticated(() => material.getActorAssertionKey(keys.actor_kid, { issuer: "https://unknown.example.test", effectiveNow: TEST_NOW }));
  expectUnauthenticated(() => material.getActorAssertionKey(keys.wrong_usage_kid, { issuer: ACTOR_ISSUER, effectiveNow: TEST_NOW }));
  expectUnauthenticated(() => material.getActorAssertionKey(keys.workload_kid, { issuer: ACTOR_ISSUER, effectiveNow: TEST_NOW }));
  expectUnauthenticated(() => material.getActorAssertionKey(keys.actor_kid, { issuer: "https://issuer.disabled.example.test", effectiveNow: TEST_NOW }));
  expectUnauthenticated(() => material.getActorAssertionKey(keys.actor_kid, { issuer: "https://issuer.envelope-only.example.test", effectiveNow: TEST_NOW }));
  expectUnauthenticated(() => material.getActorAssertionKey(keys.actor_kid, { issuer: "https://issuer.expired.example.test", effectiveNow: TEST_NOW }));

  const contextView = material.contextEnvelopeTrustView(WORKLOAD_AUDIENCE);
  expectUnauthenticated(() => contextView.getContextEnvelopeKey("missing-kid", { issuer: WORKLOAD_ISSUER, workloadId: "workload-document", effectiveNow: TEST_NOW }));
  expectUnauthenticated(() => contextView.getContextEnvelopeKey(keys.actor_kid, { issuer: WORKLOAD_ISSUER, workloadId: "workload-document", effectiveNow: TEST_NOW }));
  expectUnauthenticated(() => contextView.getContextEnvelopeKey(keys.workload_kid, { issuer: ACTOR_ISSUER, workloadId: "workload-document", effectiveNow: TEST_NOW }));
  expectUnauthenticated(() => material.contextEnvelopeTrustView("https://other.example.test").getContextEnvelopeKey(keys.workload_kid, {
    issuer: WORKLOAD_ISSUER, workloadId: "workload-document", effectiveNow: TEST_NOW,
  }));
  expectUnauthenticated(() => material.contextEnvelopeTrustView(ACTOR_AUDIENCE).getContextEnvelopeKey(keys.workload_kid, {
    issuer: WORKLOAD_ISSUER, workloadId: "workload-document", effectiveNow: TEST_NOW,
  }));

  // Runtime-signed bundles with revoked keys, disabled issuer trust and bad actor kinds.
  const rootKey = ed25519Key("root-x");
  const contentKey = ed25519Key("content-x");
  const actorKey = ed25519Key("actor-x");
  const workloadKey = ed25519Key("workload-x");
  const build = ({ actorState = "ACTIVE", workloadState = "ACTIVE", actorTrustState = "ACTIVE", allowedActorKinds = ["END_USER"], rootState = "ACTIVE" } = {}) => buildTrustBundle({
    contentKey,
    keys: [
      keyDescriptor(contentKey, { issuer: "https://trust.example.test", usages: ["CONTENT"] }),
      keyDescriptor(actorKey, { issuer: ACTOR_ISSUER, usages: ["ACTOR"], state: actorState }),
      keyDescriptor(workloadKey, { issuer: WORKLOAD_ISSUER, usages: ["WORKLOAD"], state: workloadState }),
    ],
    issuerTrusts: [
      issuerTrustDescriptor({ issuer: ACTOR_ISSUER, allowedUsages: ["ACTOR_ASSERTION"], allowedActorKinds, audiences: [ACTOR_AUDIENCE], state: actorTrustState }),
      issuerTrustDescriptor({ issuer: WORKLOAD_ISSUER, allowedUsages: ["WORKLOAD_ENVELOPE"], allowedActorKinds: ["CALLER_ONLY"], audiences: [WORKLOAD_AUDIENCE] }),
    ],
    roots: [{ rootId: "root_fs02", revision: "3", usages: ["CONTENT", "ACTOR", "WORKLOAD"], publicJwk: rootKey.publicJwk, state: rootState }],
  }).bundle;

  const revokedActor = new TrustBundleMaterial(build({ actorState: "REVOKED" }), { effectiveNow: TEST_NOW });
  expectUnauthenticated(() => revokedActor.getActorAssertionKey(actorKey.kid, { issuer: ACTOR_ISSUER, effectiveNow: TEST_NOW }));
  const revokedWorkload = new TrustBundleMaterial(build({ workloadState: "REVOKED" }), { effectiveNow: TEST_NOW });
  expectUnauthenticated(() => revokedWorkload.contextEnvelopeTrustView(WORKLOAD_AUDIENCE).getContextEnvelopeKey(workloadKey.kid, {
    issuer: WORKLOAD_ISSUER, workloadId: "workload-document", effectiveNow: TEST_NOW,
  }));
  const disabledTrust = new TrustBundleMaterial(build({ actorTrustState: "DISABLED" }), { effectiveNow: TEST_NOW });
  expectUnauthenticated(() => disabledTrust.getActorAssertionKey(actorKey.kid, { issuer: ACTOR_ISSUER, effectiveNow: TEST_NOW }));
  const callerOnlyTrust = new TrustBundleMaterial(build({ allowedActorKinds: ["CALLER_ONLY"] }), { effectiveNow: TEST_NOW });
  expectUnauthenticated(() => callerOnlyTrust.ensureActorKindAllowed(ACTOR_ISSUER, "END_USER", TEST_NOW));
  const retiringRoot = new TrustBundleMaterial(build({ rootState: "RETIRING" }), { effectiveNow: TEST_NOW });
  expectUnauthenticated(() => retiringRoot.getActorAssertionKey(actorKey.kid, { issuer: ACTOR_ISSUER, effectiveNow: TEST_NOW }));
  // REVOKED root cannot sign the bundle content, so construction already fails closed.
  expectUnauthenticated(() => new TrustBundleMaterial(build({ rootState: "REVOKED" }), { effectiveNow: TEST_NOW }));

  // Key window outside the bundle effectiveNow is rejected by validateTrustBundle.
  const shortActorKey = ed25519Key("actor-short");
  const shortBundle = buildTrustBundle({
    contentKey,
    keys: [
      keyDescriptor(contentKey, { issuer: "https://trust.example.test", usages: ["CONTENT"] }),
      keyDescriptor(shortActorKey, { issuer: ACTOR_ISSUER, usages: ["ACTOR"], validUntil: "2026-01-01T00:00:05.000Z" }),
    ],
    issuerTrusts: [
      issuerTrustDescriptor({ issuer: ACTOR_ISSUER, allowedUsages: ["ACTOR_ASSERTION"], allowedActorKinds: ["END_USER"], audiences: [ACTOR_AUDIENCE] }),
    ],
    roots: [{ rootId: "root_fs02", revision: "3", usages: ["CONTENT", "ACTOR"], publicJwk: rootKey.publicJwk }],
  }).bundle;
  expectCode(() => new TrustBundleMaterial(shortBundle, { effectiveNow: TEST_NOW }), "snapshot_stale");
});

test("trust view rejects tampered bundle content, root digest and key usage", () => {
  const tamperedSignature = structuredClone(CORE_FIXTURES.trust_bundle);
  const signature = tamperedSignature.content_signatures[0];
  const [h, p, s] = signature.split(".");
  tamperedSignature.content_signatures = [`${h}.${p}.${s[0] === "A" ? "B" : "A"}${s.slice(1)}`];
  expectUnauthenticated(() => new TrustBundleMaterial(tamperedSignature, { effectiveNow: TEST_NOW }));

  const tamperedDigest = structuredClone(CORE_FIXTURES.trust_bundle);
  tamperedDigest.content_digest = "sha256:" + "0".repeat(64);
  expectCode(() => new TrustBundleMaterial(tamperedDigest, { effectiveNow: TEST_NOW }), "integrity_error");

  const tamperedRoot = structuredClone(CORE_FIXTURES.trust_bundle);
  tamperedRoot.roots[0].root_digest = "sha256:" + "9".repeat(64);
  expectCode(() => new TrustBundleMaterial(tamperedRoot, { effectiveNow: TEST_NOW }), "integrity_error");

  const rootKey = ed25519Key("root-u");
  const contentKey = ed25519Key("content-u");
  const overUsedKey = ed25519Key("over-used");
  const overUsed = buildTrustBundle({
    contentKey,
    keys: [
      keyDescriptor(contentKey, { issuer: "https://trust.example.test", usages: ["CONTENT"] }),
      keyDescriptor(overUsedKey, { issuer: ACTOR_ISSUER, usages: ["ATTESTATION"] }),
    ],
    issuerTrusts: [],
    roots: [{ rootId: "root_fs02", revision: "3", usages: ["CONTENT", "ACTOR"], publicJwk: rootKey.publicJwk }],
  }).bundle;
  expectCode(() => new TrustBundleMaterial(overUsed, { effectiveNow: TEST_NOW }), "integrity_error");

  // Future issued_at beyond the 5s skew is stale.
  const futureBundle = buildTrustBundle({
    contentKey,
    keys: [keyDescriptor(contentKey, { issuer: "https://trust.example.test", usages: ["CONTENT"] })],
    issuerTrusts: [],
    roots: [{ rootId: "root_fs02", revision: "3", usages: ["CONTENT"], publicJwk: rootKey.publicJwk }],
    issuedAt: "2026-01-01T00:00:20.000Z",
  }).bundle;
  expectCode(() => new TrustBundleMaterial(futureBundle, { effectiveNow: TEST_NOW }), "snapshot_stale");
});

test("assertion reference and issuer trust checks reject mismatched references and audiences", () => {
  const material = fixtureMaterial();
  const reference = CORE_FIXTURES.actor_assertion.expected.reference;
  const keys = CORE_FIXTURES.trust_bundle_keys;
  expectUnauthenticated(() => material.verifyAssertionReference(
    { ...reference, actor_issuer_key_thumbprint: `${reference.actor_issuer_key_thumbprint.slice(0, -1)}${reference.actor_issuer_key_thumbprint.endsWith("A") ? "B" : "A"}` },
    { actorKind: "END_USER", effectiveNow: TEST_NOW },
  ));
  expectUnauthenticated(() => material.verifyAssertionReference(
    { ...reference, actor_issuer: "https://issuer.disabled.example.test" },
    { actorKind: "END_USER", effectiveNow: TEST_NOW },
  ));
  expectUnauthenticated(() => material.verifyAssertionReference(reference, { actorKind: "CALLER_ONLY", effectiveNow: TEST_NOW }));
  expectUnauthenticated(() => material.verifyAssertionReference({ ...reference, actor_issuer_key_thumbprint: "short" }, {
    actorKind: "END_USER", effectiveNow: TEST_NOW,
  }));
  expectUnauthenticated(() => material.validateActorAssertionExpectation({
    issuer: ACTOR_ISSUER,
    expectedAudiences: ["https://other.example.test"],
    effectiveNow: TEST_NOW,
  }));
  expectUnauthenticated(() => material.validateActorAssertionExpectation({
    issuer: "https://issuer.disabled.example.test",
    expectedAudiences: [ACTOR_AUDIENCE],
    effectiveNow: TEST_NOW,
  }));
  expectUnauthenticated(() => material.assertSigningKey({
    kid: keys.workload_kid,
    issuer: WORKLOAD_ISSUER,
    workloadId: "workload-document",
    expectedAudience: WORKLOAD_AUDIENCE,
    thumbprint: "A".repeat(43),
    effectiveNow: TEST_NOW,
  }));
  expectUnauthenticated(() => material.assertSigningKey({
    kid: keys.workload_kid,
    issuer: WORKLOAD_ISSUER,
    workloadId: "workload-document",
    expectedAudience: "https://other.example.test",
    thumbprint: keys.workload_key_thumbprint,
    effectiveNow: TEST_NOW,
  }));
});

test("trust views perform no network or store I/O", () => {
  const originalFetch = globalThis.fetch;
  let fetchCalls = 0;
  globalThis.fetch = () => {
    fetchCalls += 1;
    throw new Error("network must not be used by trust views");
  };
  try {
    const runtime = buildRuntimeFs02();
    const material = new TrustBundleMaterial(runtime.bundle, { effectiveNow: TEST_NOW });
    material.getActorAssertionKey(runtime.actorKey.kid, { issuer: ACTOR_ISSUER, effectiveNow: TEST_NOW });
    material.contextEnvelopeTrustView(WORKLOAD_AUDIENCE).getContextEnvelopeKey(runtime.workloadKey.kid, {
      issuer: WORKLOAD_ISSUER, workloadId: "workload-document", effectiveNow: TEST_NOW,
    });
    material.validateActorAssertionExpectation({ issuer: ACTOR_ISSUER, expectedAudiences: [ACTOR_AUDIENCE], effectiveNow: TEST_NOW });
    const pin = trustPinFor(runtime.bundle, runtime.rootKey);
    validateBootstrapPin(pin, { trustBundle: runtime.bundle, effectiveNow: TEST_NOW });
    assert.equal(fetchCalls, 0);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("TrustBundleMaterial rejects malformed inputs with invalid_request", () => {
  expectCode(() => new TrustBundleMaterial(null, { effectiveNow: TEST_NOW }), "invalid_request");
  expectCode(() => new TrustBundleMaterial({}, { effectiveNow: TEST_NOW }), "invalid_request");
  expectCode(() => new TrustBundleMaterial(CORE_FIXTURES.trust_bundle, { effectiveNow: "now" }), "invalid_request");
  expectCode(() => new TrustBundleMaterial(new Uint8Array([0xff, 0xfe]), { effectiveNow: TEST_NOW }), "invalid_request");
});
