import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  ContractError, HTTP_EVENT_OPERATIONS, UsageLedger, checkWireCompatibility,
  executeHttpEventOperation, validateCloudEvent,
} from "../dist/index.js";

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

test("S08 CloudEvent requires an explicit trusted audit context", () => {
  const vector = document.vectors.find((item) => item.vector_id === "event.accept");
  assert.throws(() => validateCloudEvent(vector.input.event));
  assert.equal(
    validateCloudEvent(
      vector.input.event, [], [], vector.input.audit_attribute_allowlist,
      vector.input.expected_redaction_profile,
    ).audit_id ?? validateCloudEvent(
      vector.input.event, [], [], vector.input.audit_attribute_allowlist,
      vector.input.expected_redaction_profile,
    ).data.audit_id,
    "audit-1",
  );
});

test("S08 UsageLedger keeps exact decimal equality and rejects one-unit over-reversal", () => {
  const equal = document.vectors.find((item) => item.vector_id === "usage.ledger.accept.equal-big-reversal");
  const ledger = new UsageLedger(equal.input.records);
  assert.deepEqual(ledger.append(equal.input.record), { value: "0", charge: "9007199254740992", reversal: "9007199254740992", adjustment: "0" });
  const over = document.vectors.find((item) => item.vector_id === "usage.ledger.reject.over-big-reversal-by-one");
  assert.throws(() => new UsageLedger(over.input.records).append(over.input.record), ContractError);
  const decimal = document.vectors.find((item) => item.vector_id === "usage.ledger.accept.eighteen-decimal-equal");
  assert.equal(new UsageLedger(decimal.input.records).append(decimal.input.record).value, "0");
});

test("S08 unknown enum values require the declared reader feature", () => {
  const accepted = document.vectors.find((item) => item.vector_id === "compatibility.accept.unknown-enum-with-reader-feature");
  const rejected = document.vectors.find((item) => item.vector_id === "compatibility.reject.unknown-enum-without-reader-feature");
  assert.doesNotThrow(() => checkWireCompatibility(accepted.input));
  assert.throws(() => checkWireCompatibility(rejected.input), ContractError);
});

test("S08 UsageLedger isolates accepted records from input and getter mutation", () => {
  const vector = document.vectors.find((item) => item.vector_id === "usage.accept.charge");
  const input = structuredClone(vector.input.record);
  const ledger = new UsageLedger();
  ledger.append(input);
  input.value = "999";
  const exposed = ledger.records;
  exposed[0].value = "777";
  assert.equal(ledger.projection().value, "12");
  assert.equal(ledger.records[0].value, "12");
});
