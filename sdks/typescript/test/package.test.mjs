import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import path from "node:path";
import test from "node:test";
import { promisify } from "node:util";

import { packageRoot } from "./helpers.mjs";

const execute = promisify(execFile);

test("real npm tarball is isolated and passes an empty-directory consumer golden", async () => {
  const { stdout, stderr } = await execute(process.execPath, [
    path.join(packageRoot, "scripts/check-package.mjs"),
  ], {
    cwd: packageRoot,
    maxBuffer: 8 * 1024 * 1024,
  });
  assert.equal(stderr, "");
  const summary = JSON.parse(stdout);
  assert.equal(summary.fileCount, 24);
  assert.ok(summary.files.includes("dist/jws.js"));
  assert.ok(summary.files.includes("dist/jws.d.ts"));
  assert.ok(summary.files.includes("dist/identity-context.js"));
  assert.ok(summary.files.includes("dist/identity-context.d.ts"));
  assert.ok(summary.files.includes("dist/context-envelope.js"));
  assert.ok(summary.files.includes("dist/context-envelope.d.ts"));
  assert.ok(summary.files.includes("dist/manifest.js"));
  assert.ok(summary.files.includes("dist/manifest.d.ts"));
  assert.ok(summary.files.includes("dist/policy.js"));
  assert.ok(summary.files.includes("dist/policy.d.ts"));
  assert.ok(!summary.files.some((file) => /conformance|test-only|fixture|scripts|contract/.test(file)));
  assert.match(summary.integrity, /^sha512-/);
  assert.match(summary.sha256, /^[0-9a-f]{64}$/);
  assert.deepEqual(summary.consumerExecution, {
    mode: "file",
    filename: "isolated-consumer.mjs",
    argvBytes: summary.consumerExecution.argvBytes,
  });
  assert.ok(summary.consumerExecution.argvBytes < 4096);
  assert.equal(summary.isolatedConsumer.status, "PASS");
  assert.equal(summary.isolatedConsumer.payloadBytes, 308);
  assert.equal(summary.isolatedConsumer.signatureGolden, true);
  assert.deepEqual(summary.isolatedConsumer.verifiedKids, ["foundation-registration-test-1"]);
  assert.deepEqual(summary.isolatedConsumer.identity, {
    vectors: 64,
    accepted: 14,
    rejected: 50,
  });
  assert.deepEqual(summary.isolatedConsumer.context, {
    vectors: 58,
    accepted: 16,
    rejected: 42,
  });
  assert.deepEqual(summary.isolatedConsumer.manifest, {
    vectors: 103,
    accepted: 27,
    rejected: 76,
    operation_counts: {
      approval_request_derive: 5,
      effective_action_validate: 11,
      manifest_set_validate: 4,
      manifest_submission: 8,
      manifest_validate: 51,
      namespace_validate: 12,
      urn_validate: 12,
    },
  });
});
