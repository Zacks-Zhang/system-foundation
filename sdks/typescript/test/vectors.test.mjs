import assert from "node:assert/strict";
import test from "node:test";

import {
  catalog,
  forbiddenSideEffects,
  vectorById,
  vectors,
  vectorSets,
} from "./helpers.mjs";
import { runVector } from "./vector-runner.mjs";

test("FC-03C catalog supplies 145 unique vectors, including 75 Descriptor JWS cases", (context) => {
  assert.equal(vectors.length, 145);
  assert.equal(vectorById.size, 145);
  assert.equal(catalog.catalog_digest, "sha256:c5fb6755f176b0a45b2f8e3a077ccf1660f8cd0945225403750885d47f771bf1");
  const jws = vectors.filter((vector) => vector.operation.startsWith("workload_jws_"));
  assert.equal(jws.length, 75);
  assert.equal(jws.filter((vector) => vector.expected.accepted).length, 6);
  assert.equal(jws.filter((vector) => !vector.expected.accepted).length, 69);
  assert.equal(vectors.filter((vector) => vector.expected.accepted).length, 34);
  assert.equal(vectors.filter((vector) => !vector.expected.accepted).length, 111);
  assert.deepEqual(
    Object.fromEntries(["invalid_request", "unauthenticated", "integrity_error"].map((code) => [
      code,
      jws.filter((vector) => vector.expected.error_code === code).length,
    ])),
    { invalid_request: 49, unauthenticated: 11, integrity_error: 9 },
  );
  assert.equal(vectors.length - jws.length, 70);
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
    "vectors.workload-registration-jws.v1": { count: 75, accepted: 6, rejected: 69 },
    "vectors.workload-registration.v1": { count: 28, accepted: 11, rejected: 17 },
  });
  context.diagnostic("catalog loaded: 145 vectors (34 accepted, 111 rejected); JWS 75 (6 accepted, 69 rejected)");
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
