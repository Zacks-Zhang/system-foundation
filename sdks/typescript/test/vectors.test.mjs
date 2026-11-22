import assert from "node:assert/strict";
import test from "node:test";

import { validateRegistrationFacts } from "../dist/index.js";
import {
  assertContractError,
  catalog,
  forbiddenSideEffects,
  inputValue,
  vectorById,
  vectors,
  vectorSets,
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

test("catalog supplies 170 unique vectors, including 75 Descriptor JWS and 25 RegistrationFacts cases", (context) => {
  assert.equal(vectors.length, 170);
  assert.equal(vectorById.size, 170);
  assert.equal(catalog.catalog_digest, "sha256:4cede95d80e2df7bb9921ee820efc0d063a00e9bd700e78eb12aaa0648f190a4");
  const jws = vectors.filter((vector) => vector.operation.startsWith("workload_jws_"));
  assert.equal(jws.length, 75);
  assert.equal(jws.filter((vector) => vector.expected.accepted).length, 6);
  assert.equal(jws.filter((vector) => !vector.expected.accepted).length, 69);
  assert.equal(vectors.filter((vector) => vector.expected.accepted).length, 41);
  assert.equal(vectors.filter((vector) => !vector.expected.accepted).length, 129);
  assert.deepEqual(
    Object.fromEntries(["invalid_request", "unauthenticated", "integrity_error"].map((code) => [
      code,
      jws.filter((vector) => vector.expected.error_code === code).length,
    ])),
    { invalid_request: 49, unauthenticated: 11, integrity_error: 9 },
  );
  assert.equal(vectors.length - jws.length, 95);
  assert.deepEqual(Object.fromEntries(vectorSets.map(({ document }) => [
    document.source_id,
    {
      count: document.vectors.length,
      accepted: document.vectors.filter((vector) => vector.expected.accepted).length,
      rejected: document.vectors.filter((vector) => !vector.expected.accepted).length,
    },
  ])), {
    "vectors.compatibility.v1": { count: 11, accepted: 3, rejected: 8 },
    "vectors.jcs.v1": { count: 16, accepted: 9, rejected: 7 },
    "vectors.problem.v1": { count: 15, accepted: 5, rejected: 10 },
    "vectors.registration-facts.v1": { count: 25, accepted: 7, rejected: 18 },
    "vectors.workload-registration-jws.v1": { count: 75, accepted: 6, rejected: 69 },
    "vectors.workload-registration.v1": { count: 28, accepted: 11, rejected: 17 },
  });
  context.diagnostic("catalog loaded: 170 vectors (41 accepted, 129 rejected); RegistrationFacts 25 (7 accepted, 18 rejected); JWS 75 (6 accepted, 69 rejected)");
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

for (const vector of vectors) {
  test(`vector ${vector.vector_id}`, () => runVector(vector));
}
