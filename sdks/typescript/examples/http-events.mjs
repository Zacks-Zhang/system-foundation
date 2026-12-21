#!/usr/bin/env node
/** Executable S08 HTTP/event example and language-neutral vector probe. */
import { readFileSync } from "node:fs";

import { ContractError, executeHttpEventOperation } from "../dist/index.js";

const args = process.argv.slice(2);
if (args.length === 0) {
  console.log(JSON.stringify({ contract_version: "1.0", surface: "http-events", production_http_collector: "UNCOVERED" }));
  process.exit(0);
}
if (args.length !== 4) throw new Error("--catalog and --vector must be supplied together");
const values = new Map();
for (let index = 0; index < args.length; index += 2) values.set(args[index], args[index + 1]);
const catalog = JSON.parse(readFileSync(values.get("--catalog"), "utf8"));
const document = JSON.parse(readFileSync(values.get("--vector"), "utf8"));
if (document.catalog_digest !== catalog.catalog_digest || document.test_only !== true) {
  throw new Error("S08 vector catalog binding or test-only marker mismatch");
}
const results = document.vectors.map((vector) => {
  const result = { vector_id: vector.vector_id, canonical_hex: null, digest: null, accepted: true, error_code: null };
  try {
    const material = executeHttpEventOperation(vector.operation, vector.input);
    result.canonical_hex = Buffer.from(material.canonical).toString("hex");
    result.digest = material.digest;
  } catch (error) {
    if (!(error instanceof ContractError)) throw error;
    result.accepted = false;
    result.error_code = error.error_code;
  }
  return result;
});
console.log(JSON.stringify(results));
