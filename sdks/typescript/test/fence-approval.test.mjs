import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { ContractError } from "../dist/errors.js";
import {
  FENCE_APPROVAL_OPERATIONS,
  executeFenceApprovalOperation,
} from "../dist/fence-approval.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "../../..");
const document = JSON.parse(await readFile(path.join(root, "contract/generated/vectors/fence-approval.json"), "utf8"));

function run(vector) {
  try {
    const material = executeFenceApprovalOperation(vector.operation, {
      ...vector.input,
      signer: () => "fixture.signature.part",
    });
    return { accepted: true, error_code: null, digest: material.digest };
  } catch (error) {
    assert.ok(error instanceof ContractError);
    return { accepted: false, error_code: error.error_code };
  }
}

test("S07 vector inventory is closed and test-only", () => {
  assert.equal(document.test_only, true);
  assert.equal(document.vectors.length, 46);
  for (const vector of document.vectors) assert.ok(FENCE_APPROVAL_OPERATIONS.includes(vector.operation));
});

for (const vector of document.vectors) {
  test(vector.vector_id, () => {
    const actual = run(vector);
    assert.equal(actual.accepted, vector.expected.accepted);
    assert.equal(actual.error_code, vector.expected.error_code);
    if (vector.expected.accepted) assert.equal(actual.digest, vector.expected.digest);
  });
}
