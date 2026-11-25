import assert from "node:assert/strict";
import test from "node:test";

import { validateRegistrationFacts } from "../dist/index.js";
import { VECTOR_OPERATIONS } from "../dist/conformance.js";
import {
  assertContractError,
  catalog,
  forbiddenSideEffects,
  inputValue,
  vectorById,
  vectors,
  allVectorSets,
} from "./helpers.mjs";
import { runVector } from "./vector-runner.mjs";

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

test("catalog supplies all 487 vectors and preserves the T01 regression subset", (context) => {
  assert.equal(vectors.length, 487);
  assert.equal(vectorById.size, 487);
  assert.equal(catalog.catalog_digest, "sha256:968b973b5018dae944a52b21c8229d818345ebe023d4ad7e259471128a73461d");
  const jws = vectors.filter((vector) => vector.operation.startsWith("workload_jws_"));
  assert.equal(jws.length, 75);
  assert.equal(jws.filter((vector) => vector.expected.accepted).length, 6);
  assert.equal(jws.filter((vector) => !vector.expected.accepted).length, 69);
  assert.equal(vectors.filter((vector) => vector.expected.accepted).length, 130);
  assert.equal(vectors.filter((vector) => !vector.expected.accepted).length, 357);
  assert.deepEqual(
    Object.fromEntries(["invalid_request", "unauthenticated", "integrity_error"].map((code) => [
      code,
      jws.filter((vector) => vector.expected.error_code === code).length,
    ])),
    { invalid_request: 49, unauthenticated: 11, integrity_error: 9 },
  );
  assert.equal(vectors.length - jws.length, 412);
  assert.deepEqual(Object.fromEntries(allVectorSets.map(({ document }) => [
    document.source_id,
    {
      count: document.vectors.length,
      accepted: document.vectors.filter((vector) => vector.expected.accepted).length,
      rejected: document.vectors.filter((vector) => !vector.expected.accepted).length,
    },
  ])), {
    "vectors.compatibility.v1": { count: 11, accepted: 3, rejected: 8 },
    "vectors.context-envelope.v1": { count: 58, accepted: 16, rejected: 42 },
    "vectors.identity-context.v1": { count: 64, accepted: 14, rejected: 50 },
    "vectors.jcs.v1": { count: 16, accepted: 9, rejected: 7 },
    "vectors.manifest.v1": { count: 103, accepted: 27, rejected: 76 },
    "vectors.policy.v1": { count: 92, accepted: 32, rejected: 60 },
    "vectors.problem.v1": { count: 15, accepted: 5, rejected: 10 },
    "vectors.registration-facts.v1": { count: 25, accepted: 7, rejected: 18 },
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
  const legacy = allVectorSets
    .filter(({ document }) => legacySourceIds.has(document.source_id))
    .flatMap(({ document }) => document.vectors);
  assert.equal(legacy.length, 170);
  assert.equal(legacy.filter((vector) => vector.expected.accepted).length, 41);
  assert.equal(legacy.filter((vector) => !vector.expected.accepted).length, 129);
  const registrationFacts = allVectorSets.find(
    ({ document }) => document.source_id === "vectors.registration-facts.v1",
  ).document.vectors;
  assert.equal(registrationFacts.length, 25);
  assert.equal(registrationFacts.filter((vector) => vector.expected.accepted).length, 7);
  assert.equal(registrationFacts.filter((vector) => !vector.expected.accepted).length, 18);
  const manifest = allVectorSets.find(({ document }) => document.source_id === "vectors.manifest.v1").document.vectors;
  assert.equal(manifest.length, 103);
  assert.equal(manifest.filter((vector) => vector.expected.accepted).length, 27);
  assert.equal(manifest.filter((vector) => !vector.expected.accepted).length, 76);
  const identity = allVectorSets.find(
    ({ document }) => document.source_id === "vectors.identity-context.v1",
  ).document.vectors;
  assert.equal(identity.length, 64);
  assert.equal(identity.filter((vector) => vector.expected.accepted).length, 14);
  assert.equal(identity.filter((vector) => !vector.expected.accepted).length, 50);
  const contextVectors = allVectorSets.find(
    ({ document }) => document.source_id === "vectors.context-envelope.v1",
  ).document.vectors;
  assert.equal(contextVectors.length, 58);
  assert.equal(contextVectors.filter((vector) => vector.expected.accepted).length, 16);
  assert.equal(contextVectors.filter((vector) => !vector.expected.accepted).length, 42);
  const policyOperations = [
    "authorization_data_scope_validate", "data_scope_compile", "data_scope_digest",
    "delegation_constraints_validate", "hook_expression_validate", "policy_bundle_compile",
    "policy_bundle_validate", "policy_composition_digest", "policy_decision",
    "policy_expr_validate", "policy_fragment_digest", "policy_head_validate", "policy_rbac_compile",
    "policy_rbac_inputs_digest", "policy_scope_validate", "policy_source_digest",
  ];
  assert.deepEqual(
    [...new Set(vectors.map((vector) => vector.operation))].sort(),
    [...Object.keys(VECTOR_OPERATIONS), ...policyOperations].sort(),
  );
  context.diagnostic("catalog loaded: 487 vectors (130 accepted, 357 rejected); policy 92 (32 accepted, 60 rejected); legacy 170 (41 accepted, 129 rejected); Manifest 103 (27 accepted, 76 rejected); context 58 (16 accepted, 42 rejected); identity 64 (14 accepted, 50 rejected); JWS 75 (6 accepted, 69 rejected); RegistrationFacts 25 (7 accepted, 18 rejected)");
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
      ]) {
        if (Object.hasOwn(result, field)) assert.equal(result[field], null, vector.vector_id + ":" + field);
      }
    }
  }
});

for (const vector of vectors) {
  test(`vector ${vector.vector_id}`, () => runVector(vector));
}
