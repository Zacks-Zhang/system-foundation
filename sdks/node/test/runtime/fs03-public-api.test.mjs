import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import * as sdk from "../../dist/index.js";

const repositoryRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../..");
const examplePath = path.join(repositoryRoot, "sdks/node/examples/fs03-policy-pep.mjs");

const FS03_RUNTIME_EXPORTS = [
  "Decision",
  "LocalPep",
  "PolicyMaterialConfig",
  "PolicyMaterialLimits",
  "PolicyRecoveryCheckpoint",
  "PolicyRefresher",
  "PolicySnapshotAuthority",
  "RefreshReport",
  "RuntimePolicyMaterialSource",
  "VerifiedPolicySnapshot",
];

test("package root exports the FS-03 runtime symbols", () => {
  for (const name of FS03_RUNTIME_EXPORTS) {
    assert.ok(Object.hasOwn(sdk, name), `missing export ${name}`);
  }
  assert.equal(typeof sdk.PolicySnapshotAuthority, "function");
  assert.equal(typeof sdk.PolicyRefresher, "function");
  assert.equal(typeof sdk.LocalPep, "function");
  assert.equal(typeof sdk.RuntimePolicyMaterialSource, "function");
  assert.equal(typeof sdk.VerifiedPolicySnapshot, "function");
});

test("FS-03 runtime additions to Runtime are additive", () => {
  assert.equal(typeof sdk.Runtime.prototype.effectiveNow, "function");
  assert.equal(typeof sdk.Runtime.prototype.refreshNow, "function");
  assert.ok(Object.getOwnPropertyDescriptor(sdk.Runtime.prototype, "material")?.get !== undefined);
});

test("the FS-03 Node example runs offline and reports explicit UNCOVERED markers", () => {
  const stdout = execFileSync(process.execPath, [examplePath], { encoding: "utf8", maxBuffer: 4 * 1024 * 1024 });
  const report = JSON.parse(stdout);
  assert.equal(report.runtime_state_after_bootstrap, "READY");
  assert.equal(report.local_read_decision.decision, "ALLOW");
  assert.equal(report.local_read_decision.effective_category, "LOCAL_READ");
  assert.equal(report.fresh_sensitive_decision.decision, "DENY");
  assert.equal(report.fresh_sensitive_decision.reason_code, "fresh_facts_required");
  assert.equal(report.refresh_outcome, "PUBLISHED");
  assert.equal(report.refresh_attestation_advanced, true);
  assert.equal(report.test_only_fixture, true);
  for (const marker of [
    "REAL_FOUNDATION_ONLINE_ATTESTATION",
    "REAL_PLATFORM_INTEROP",
    "PRODUCTION_KMS",
    "FULL_PROVENANCE_CONTEXT",
    "FRESH_FACTS",
  ]) {
    assert.equal(report[marker], "UNCOVERED", marker);
  }
  assert.doesNotMatch(stdout, /PRIVATE KEY|-----BEGIN/);
  assert.doesNotMatch(stdout, /eyJ[A-Za-z0-9_-]{10,}/);
  assert.doesNotMatch(stdout, /Bearer /);
});

test("dist runtime modules stay free of test fixtures and private material", () => {
  for (const name of ["policy-materials.js", "local-pep.js"]) {
    const source = readFileSync(path.join(repositoryRoot, "sdks/node/dist/runtime", name), "utf8");
    assert.doesNotMatch(source, /test_only|fs03-support|contract\/generated/);
    assert.doesNotMatch(source, /PRIVATE KEY|-----BEGIN/);
    assert.doesNotMatch(source, /node:(?:fs|net|http|https|tls)/);
  }
});
