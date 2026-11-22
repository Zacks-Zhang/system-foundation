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

test("FC-03C catalog supplies 143 unique vectors, including 73 Descriptor JWS cases", (context) => {
  assert.equal(vectors.length, 143);
  assert.equal(vectorById.size, 143);
  assert.equal(catalog.catalog_digest, "sha256:21db920993622c0920316a8e77909f0750022e34e69b49b991c3f4042bc56552");
  const jws = vectors.filter((vector) => vector.operation.startsWith("workload_jws_"));
  assert.equal(jws.length, 73);
  assert.equal(jws.filter((vector) => vector.expected.accepted).length, 6);
  assert.equal(jws.filter((vector) => !vector.expected.accepted).length, 67);
  assert.equal(vectors.filter((vector) => vector.expected.accepted).length, 34);
  assert.equal(vectors.filter((vector) => !vector.expected.accepted).length, 109);
  assert.deepEqual(
    Object.fromEntries(["invalid_request", "unauthenticated", "integrity_error"].map((code) => [
      code,
      jws.filter((vector) => vector.expected.error_code === code).length,
    ])),
    { invalid_request: 47, unauthenticated: 11, integrity_error: 9 },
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
    "vectors.workload-registration-jws.v1": { count: 73, accepted: 6, rejected: 67 },
    "vectors.workload-registration.v1": { count: 28, accepted: 11, rejected: 17 },
  });
  context.diagnostic("catalog loaded: 143 vectors (34 accepted, 109 rejected); JWS 73 (6 accepted, 67 rejected)");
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
