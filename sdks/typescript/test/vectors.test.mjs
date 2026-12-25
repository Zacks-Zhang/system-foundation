import assert from "node:assert/strict";
import test, { beforeEach } from "node:test";

import { validateRegistrationFacts } from "../dist/index.js";
import { VECTOR_OPERATIONS } from "../dist/conformance.js";
import {
  assertContractError,
  catalog,
  forbiddenSideEffects,
  inputValue,
  policyVectorSet,
  vectorById,
  vectors,
  vectorSets,
} from "./helpers.mjs";
import { runVector } from "./vector-runner.mjs";

// Snapshot vectors reach the public policy dispatcher, whose aggregate deadline reads
// performance.now. Freeze it per test so vector outcomes depend only on semantic inputs.
beforeEach((context) => {
  context.mock.method(performance, "now", () => 0);
});

test("RegistrationFacts binding grammar precedes integrity comparisons", () => {
  const vector = vectors.find((item) =>
    item.operation === "registration_facts_read" && item.expected.accepted
  );
  assert.ok(vector, "an accepted RegistrationFacts read vector is required");
  const value = inputValue(vector);
  const options = {
    expectedManifestDigest: vector.input.expected_manifest_digest,
    expectedWorkloadId: vector.input.expected_workload_id,
    registrationFactsDigest: vector.input.registration_facts_digest,
  };
  const malformedDigests = [
    "",
    `sha256:${"0".repeat(63)}`,
    `sha256:${"A".repeat(64)}`,
    `sha256:${"0".repeat(64)}\n`,
  ];
  for (const field of ["expectedManifestDigest", "registrationFactsDigest"]) {
    for (const malformed of malformedDigests) {
      assertContractError(
        () => validateRegistrationFacts(value, { ...options, [field]: malformed }),
        "invalid_request",
      );
    }
  }
  for (const malformed of ["", "1workload", "Workload", "wl.example", "wl_example\n", "a".repeat(129)]) {
    assertContractError(
      () => validateRegistrationFacts(value, { ...options, expectedWorkloadId: malformed }),
      "invalid_request",
    );
  }
  assertContractError(
    () => validateRegistrationFacts(value, { ...options, executable: "false" }),
    "invalid_request",
  );

  const zeroDigest = `sha256:${"0".repeat(64)}`;
  const oneDigest = `sha256:${"1".repeat(64)}`;
  const otherManifestDigest = options.expectedManifestDigest === zeroDigest ? oneDigest : zeroDigest;
  const otherFactsDigest = options.registrationFactsDigest === zeroDigest ? oneDigest : zeroDigest;
  const otherWorkloadId = options.expectedWorkloadId === "wl_other" ? "wl_different" : "wl_other";
  for (const mismatch of [
    { expectedManifestDigest: otherManifestDigest },
    { registrationFactsDigest: otherFactsDigest },
    { expectedWorkloadId: otherWorkloadId },
  ]) {
    assertContractError(
      () => validateRegistrationFacts(value, { ...options, ...mismatch }),
      "integrity_error",
    );
  }
});

test("catalog supplies all 619 vectors and preserves the T01 regression subset", (context) => {
  assert.equal(vectors.length, 619);
  assert.equal(vectorById.size, 619);
  assert.equal(Object.hasOwn(catalog, "catalog_digest"), false);
  assert.match(catalog.machine_identity.digest, /^sha256:[0-9a-f]{64}$/);
  assert.match(catalog.generation_profile.digest, /^sha256:[0-9a-f]{64}$/);
  assert.ok(policyVectorSet);
  assert.equal(policyVectorSet.document.inventory_only, true);
  assert.equal(policyVectorSet.document.vectors.length, 92);
  assert.deepEqual(policyVectorSet.document.runnable_operations, []);
  assert.equal(catalog.policy_operation_stage_allowlist.length, 0);
  const jws = vectors.filter((vector) => vector.operation.startsWith("workload_jws_"));
  assert.equal(jws.length, 75);
  assert.equal(jws.filter((vector) => vector.expected.accepted).length, 6);
  assert.equal(jws.filter((vector) => !vector.expected.accepted).length, 69);
  assert.equal(vectors.filter((vector) => vector.expected.accepted).length, 166);
  assert.equal(vectors.filter((vector) => !vector.expected.accepted).length, 453);
  assert.deepEqual(
    Object.fromEntries(["invalid_request", "unauthenticated", "integrity_error"].map((code) => [
      code,
      jws.filter((vector) => vector.expected.error_code === code).length,
    ])),
    { invalid_request: 49, unauthenticated: 11, integrity_error: 9 },
  );
  assert.equal(vectors.length - jws.length, 544);
  assert.deepEqual(Object.fromEntries(vectorSets.map(({ document }) => [
    document.source_id,
    {
      count: document.vectors.length,
      accepted: document.vectors.filter((vector) => vector.expected.accepted).length,
      rejected: document.vectors.filter((vector) => !vector.expected.accepted).length,
    },
  ])), {
    "vectors.compatibility.v1": { count: 11, accepted: 3, rejected: 8 },
    "vectors.context-envelope.v1": { count: 58, accepted: 16, rejected: 42 },
    "vectors.fence-approval.v1": { count: 46, accepted: 18, rejected: 28 },
    "vectors.http-events.v1": { count: 80, accepted: 26, rejected: 54 },
    "vectors.identity-context.v1": { count: 64, accepted: 14, rejected: 50 },
    "vectors.jcs.v1": { count: 16, accepted: 9, rejected: 7 },
    "vectors.manifest.v1": { count: 103, accepted: 27, rejected: 76 },
    "vectors.problem.v1": { count: 15, accepted: 5, rejected: 10 },
    "vectors.registration-facts.v1": { count: 25, accepted: 7, rejected: 18 },
    "vectors.snapshot.v1": { count: 98, accepted: 24, rejected: 74 },
    "vectors.workload-registration-jws.v1": { count: 75, accepted: 6, rejected: 69 },
    "vectors.workload-registration.v1": { count: 28, accepted: 11, rejected: 17 },
  });
  const legacySourceIds = new Set(Object.keys({
    "vectors.compatibility.v1": true,
    "vectors.jcs.v1": true,
    "vectors.problem.v1": true,
    "vectors.registration-facts.v1": true,
    "vectors.workload-registration-jws.v1": true,
    "vectors.workload-registration.v1": true,
  }));
  const legacy = vectorSets
    .filter(({ document }) => legacySourceIds.has(document.source_id))
    .flatMap(({ document }) => document.vectors);
  assert.equal(legacy.length, 170);
  assert.equal(legacy.filter((vector) => vector.expected.accepted).length, 41);
  assert.equal(legacy.filter((vector) => !vector.expected.accepted).length, 129);
  const registrationFacts = vectorSets.find(
    ({ document }) => document.source_id === "vectors.registration-facts.v1",
  ).document.vectors;
  assert.equal(registrationFacts.length, 25);
  assert.equal(registrationFacts.filter((vector) => vector.expected.accepted).length, 7);
  assert.equal(registrationFacts.filter((vector) => !vector.expected.accepted).length, 18);
  const manifest = vectorSets.find(({ document }) => document.source_id === "vectors.manifest.v1").document.vectors;
  assert.equal(manifest.length, 103);
  assert.equal(manifest.filter((vector) => vector.expected.accepted).length, 27);
  assert.equal(manifest.filter((vector) => !vector.expected.accepted).length, 76);
  const identity = vectorSets.find(
    ({ document }) => document.source_id === "vectors.identity-context.v1",
  ).document.vectors;
  assert.equal(identity.length, 64);
  assert.equal(identity.filter((vector) => vector.expected.accepted).length, 14);
  assert.equal(identity.filter((vector) => !vector.expected.accepted).length, 50);
  const contextVectors = vectorSets.find(
    ({ document }) => document.source_id === "vectors.context-envelope.v1",
  ).document.vectors;
  assert.equal(contextVectors.length, 58);
  assert.equal(contextVectors.filter((vector) => vector.expected.accepted).length, 16);
  assert.equal(contextVectors.filter((vector) => !vector.expected.accepted).length, 42);
  assert.deepEqual(
    [...new Set(vectors.map((vector) => vector.operation))].sort(),
    Object.keys(VECTOR_OPERATIONS).sort(),
  );
  context.diagnostic("catalog loaded: 619 vectors (166 accepted, 453 rejected); legacy 170 (41 accepted, 129 rejected); Manifest 103 (27 accepted, 76 rejected); context 58 (16 accepted, 42 rejected); identity 64 (14 accepted, 50 rejected); JWS 75 (6 accepted, 69 rejected); RegistrationFacts 25 (7 accepted, 18 rejected)");
  for (const vector of vectors) {
    assert.deepEqual(vector.forbidden_side_effects, forbiddenSideEffects, vector.vector_id);
    assert.equal(Object.hasOwn(vector.expected, "accepted"), true, vector.vector_id);
    assert.equal(Object.hasOwn(vector.expected, "error_code"), true, vector.vector_id);
  }
  const problemNegatives = vectors.filter(
    (vector) => vector.operation === "problem" && !vector.expected.accepted,
  );
  assert.equal(problemNegatives.length, 10);
  assert.ok(problemNegatives.every((vector) => vector.expected.error_code === "invalid_request"));
});

const snapshotSignedOperations = new Set([
  "bootstrap_pin_validate", "identity_snapshot_validate", "policy_attestation_validate",
  "registration_snapshot_validate", "revocation_validate", "root_rotation_verify", "snapshot_head_validate",
  "trust_bundle_validate",
]);

test("operation result projections are closed and rejected derived fields are empty", () => {
  for (const vector of vectors) {
    const result = runVector(vector);
    const fields = [
      "accepted",
      "canonical_hex",
      "digest",
      "error_code",
      "vector_id",
    ];
    if (vector.operation.startsWith("workload_jws_")) fields.push("jws", "verified_kids");
    if (vector.operation === "manifest_submission") fields.push("status");
    if (vector.operation === "approval_request_derive") fields.push("operation_digest", "payload_digest");
    if (vector.operation === "actor_context_validate") fields.push("actor_context_digest", "execution_digest");
    if (vector.operation === "actor_assertion_verify") {
      fields.push(
        "actor_assertion_reference",
        "actor_context_digest",
        "execution_digest",
        "verified_kid",
      );
    }
    if (vector.operation === "delegation_validate") {
      fields.push("chain_digest", "chain_refs", "remaining_depth");
    }
    if (vector.operation === "context_envelope_validate") {
      fields.push("jti", "raw_envelope_digest", "request_binding_digest", "scope_digest", "verified_kid");
    }
    if (vector.operation === "replay_consume") fields.push("jti");
    if (vector.operation === "async_context_validate" || vector.operation === "async_context_restore") {
      fields.push("record_digest", "verified_kid");
    }
    if (snapshotSignedOperations.has(vector.operation)) fields.push("verified_kid");
    if (vector.operation === "revocation_page_apply") fields.push("next_cursor");
    assert.deepEqual(Object.keys(result).sort(), fields.sort(), vector.vector_id);
    if (!result.accepted) {
      assert.equal(result.canonical_hex, null, vector.vector_id);
      assert.equal(result.digest, null, vector.vector_id);
      if (Object.hasOwn(result, "status")) assert.equal(result.status, null, vector.vector_id);
      if (Object.hasOwn(result, "operation_digest")) assert.equal(result.operation_digest, null, vector.vector_id);
      if (Object.hasOwn(result, "payload_digest")) assert.equal(result.payload_digest, null, vector.vector_id);
      if (Object.hasOwn(result, "jws")) assert.equal(result.jws, null, vector.vector_id);
      if (Object.hasOwn(result, "verified_kids")) assert.equal(result.verified_kids, null, vector.vector_id);
      for (const field of [
        "actor_assertion_reference",
        "actor_context_digest",
        "chain_digest",
        "chain_refs",
        "execution_digest",
        "remaining_depth",
        "verified_kid",
        "jti",
        "raw_envelope_digest",
        "request_binding_digest",
        "scope_digest",
        "record_digest",
        "next_cursor",
      ]) {
        if (Object.hasOwn(result, field)) assert.equal(result[field], null, vector.vector_id + ":" + field);
      }
    }
  }
});

for (const vector of vectors) {
  test(`vector ${vector.vector_id}`, () => runVector(vector));
}
