import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import path from "node:path";
import { promisify } from "node:util";

import test from "node:test";

import { catalogPath, packageRoot, repositoryRoot, vectorSets } from "./helpers.mjs";

const execute = promisify(execFile);

for (const { path: vectorPath, document } of vectorSets) {
  test(`probe matches its closed result projection for ${path.basename(vectorPath)}`, async () => {
    const { stdout, stderr } = await execute(
      process.execPath,
      [path.join(packageRoot, "dist/conformance.js"), "--catalog", catalogPath, "--vector", vectorPath],
      { cwd: repositoryRoot, maxBuffer: 4 * 1024 * 1024 },
    );
    assert.equal(stderr, "");
    const results = JSON.parse(stdout);
    assert.ok(Array.isArray(results));
    assert.equal(results.length, document.vectors.length);
    assert.deepEqual(
      results.map((result) => result.vector_id),
      document.vectors.map((vector) => vector.vector_id),
    );

    for (let index = 0; index < results.length; index += 1) {
      const result = results[index];
      const vector = document.vectors[index];
      const expected = vector.expected;
      const isJws = vector.operation.startsWith("workload_jws_");
      assert.deepEqual(Object.keys(result).sort(), isJws ? [
        "accepted",
        "canonical_hex",
        "digest",
        "error_code",
        "jws",
        "vector_id",
        "verified_kids",
      ] : [
        "accepted",
        "canonical_hex",
        "digest",
        "error_code",
        "vector_id",
      ]);
      assert.equal(result.accepted, expected.accepted, vector.vector_id);
      assert.equal(result.error_code, expected.error_code, vector.vector_id);
      if (Object.hasOwn(expected, "canonical_hex")) {
        assert.equal(result.canonical_hex, expected.canonical_hex, vector.vector_id);
      }
      if (Object.hasOwn(expected, "digest")) {
        assert.equal(result.digest, expected.digest, vector.vector_id);
      }
      if (Object.hasOwn(expected, "jws")) {
        assert.deepEqual(result.jws, expected.jws, vector.vector_id);
      }
      if (Object.hasOwn(expected, "verified_kids")) {
        assert.deepEqual(result.verified_kids, expected.verified_kids, vector.vector_id);
      }
      if (!expected.accepted) {
        assert.equal(result.canonical_hex, null, vector.vector_id);
        assert.equal(result.digest, null, vector.vector_id);
        if (isJws) {
          assert.equal(result.jws, null, vector.vector_id);
          assert.equal(result.verified_kids, null, vector.vector_id);
        }
      }
    }
  });
}
