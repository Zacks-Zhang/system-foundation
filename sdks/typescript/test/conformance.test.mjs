import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import path from "node:path";
import { promisify } from "node:util";

import test from "node:test";

import { catalogPath, packageRoot, repositoryRoot, vectorSets } from "./helpers.mjs";

const execute = promisify(execFile);
const baseFields = ["accepted", "canonical_hex", "digest", "error_code", "vector_id"];

function projectionFields(operation) {
  if (operation.startsWith("workload_jws_")) {
    return [...baseFields, "jws", "verified_kids"].sort();
  }
  if (operation === "manifest_submission") {
    return [...baseFields, "status"].sort();
  }
  if (operation === "approval_request_derive") {
    return [...baseFields, "operation_digest", "payload_digest"].sort();
  }
  if (operation === "actor_context_validate") {
    return [...baseFields, "actor_context_digest", "execution_digest"].sort();
  }
  if (operation === "actor_assertion_verify") {
    return [
      ...baseFields,
      "actor_assertion_reference",
      "actor_context_digest",
      "execution_digest",
      "verified_kid",
    ].sort();
  }
  if (operation === "delegation_validate") {
    return [...baseFields, "chain_digest", "chain_refs", "remaining_depth"].sort();
  }
  if (operation === "context_envelope_validate") {
    return [
      ...baseFields,
      "jti",
      "raw_envelope_digest",
      "request_binding_digest",
      "scope_digest",
      "verified_kid",
    ].sort();
  }
  if (operation === "replay_consume") return [...baseFields, "jti"].sort();
  if (operation === "async_context_validate" || operation === "async_context_restore") {
    return [...baseFields, "record_digest", "verified_kid"].sort();
  }
  // S06 snapshot projections mirror conformance/l0.py _projection_fields exactly.
  const snapshotSignedOperations = new Set([
    "bootstrap_pin_validate", "identity_snapshot_validate", "policy_attestation_validate",
    "registration_snapshot_validate", "revocation_validate", "root_rotation_verify", "snapshot_head_validate",
    "trust_bundle_validate",
  ]);
  if (snapshotSignedOperations.has(operation)) return [...baseFields, "verified_kid"].sort();
  if (operation === "revocation_page_apply") return [...baseFields, "next_cursor"].sort();
  return [...baseFields].sort();
}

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
      assert.deepEqual(Object.keys(result).sort(), projectionFields(vector.operation));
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
      if (vector.operation === "manifest_submission" && Object.hasOwn(expected, "status")) {
        assert.equal(result.status, expected.status, vector.vector_id);
      }
      if (vector.operation === "approval_request_derive" && Object.hasOwn(expected, "operation_digest")) {
        assert.equal(result.operation_digest, expected.operation_digest, vector.vector_id);
      }
      if (vector.operation === "approval_request_derive" && Object.hasOwn(expected, "payload_digest")) {
        assert.equal(result.payload_digest, expected.payload_digest, vector.vector_id);
      }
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
        if (Object.hasOwn(expected, field)) {
          assert.deepEqual(result[field], expected[field], vector.vector_id + ":" + field);
        }
      }
      if (!expected.accepted) {
        assert.equal(result.canonical_hex, null, vector.vector_id);
        assert.equal(result.digest, null, vector.vector_id);
        if (isJws) {
          assert.equal(result.jws, null, vector.vector_id);
          assert.equal(result.verified_kids, null, vector.vector_id);
        }
        if (vector.operation === "manifest_submission") {
          assert.equal(result.status, null, vector.vector_id);
        }
        if (vector.operation === "approval_request_derive") {
          assert.equal(result.operation_digest, null, vector.vector_id);
          assert.equal(result.payload_digest, null, vector.vector_id);
        }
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
}
