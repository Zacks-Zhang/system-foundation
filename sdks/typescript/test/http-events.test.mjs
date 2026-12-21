import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { ContractError, HTTP_EVENT_OPERATIONS, executeHttpEventOperation } from "../dist/index.js";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
const document = JSON.parse(readFileSync(resolve(root, "contract/generated/vectors/http-events.json"), "utf8"));
const bytes = (value) => Buffer.from(value).toString("hex");

test("S08 routes every vector operation", () => {
  assert.deepEqual(new Set(document.vectors.map((vector) => vector.operation)), new Set(HTTP_EVENT_OPERATIONS));
});

for (const vector of document.vectors) {
  test(`S08 ${vector.vector_id}`, () => {
    if (vector.expected.accepted) {
      const result = executeHttpEventOperation(vector.operation, vector.input);
      assert.equal(bytes(result.canonical), vector.expected.canonical_hex);
      assert.equal(result.digest, vector.expected.digest);
    } else {
      assert.throws(
        () => executeHttpEventOperation(vector.operation, vector.input),
        (error) => error instanceof ContractError && error.error_code === vector.expected.error_code,
      );
    }
  });
}
