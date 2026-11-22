import assert from "node:assert/strict";

import {
  ContractError,
  registrationFactsDigest,
  validateRegistrationFacts,
} from "../dist/index.js";

const results = [];
for (const state of ["ACCEPTED", "ACTIVE", "DISABLED", "REVOKED"]) {
  const facts = {
    manifest: {
      publisher_id: "pub_example",
      module_id: "mod_example",
      manifest_revision: "42",
      manifest_digest: `sha256:${"1".repeat(64)}`,
      state,
    },
    workload: {
      workload_id: "wl_example",
      state: "ACTIVE",
      revision: "7",
    },
  };
  const options = {
    expectedManifestDigest: facts.manifest.manifest_digest,
    expectedWorkloadId: facts.workload.workload_id,
    registrationFactsDigest: registrationFactsDigest(facts),
  };
  validateRegistrationFacts(facts, options);

  let executable = true;
  let errorCode = null;
  try {
    validateRegistrationFacts(facts, { ...options, executable: true });
  } catch (error) {
    if (!(error instanceof ContractError)) throw error;
    executable = false;
    errorCode = error.error_code;
  }
  assert.equal(executable, state === "ACTIVE");
  assert.equal(errorCode, state === "ACTIVE" ? null : "forbidden");
  results.push({ state, readable: true, executable, error_code: errorCode });
}

console.log(JSON.stringify({ contract_version: "1.0", results }, null, 2));
