import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { ContractError } from "../dist/index.js";
import { descriptorPreimageSchema } from "../dist/_generated/index.js";

export const packageRoot = fileURLToPath(new URL("../", import.meta.url));
export const repositoryRoot = path.resolve(packageRoot, "../..");
export const catalogPath = path.join(repositoryRoot, "contract/generated/catalog.json");

export async function readJson(pathname) {
  return JSON.parse(await readFile(pathname, "utf8"));
}

export const catalog = await readJson(catalogPath);

export const allVectorSets = await Promise.all(
  catalog.artifacts
    .filter((artifact) => artifact.kind === "vectors")
    .map(async (artifact) => ({
      path: path.join(path.dirname(catalogPath), artifact.path),
      document: await readJson(path.join(path.dirname(catalogPath), artifact.path)),
    })),
);

// The standalone conformance CLI retains its pre-S05 operation registry.
// Policy vectors are executed through the public SDK API in policy.test.mjs.
export const vectorSets = allVectorSets.filter(
  ({ document }) => document.source_id !== "vectors.policy.v1",
);

export const vectors = allVectorSets.flatMap(({ document }) => document.vectors);
export const vectorById = new Map(vectors.map((vector) => [vector.vector_id, vector]));

export const forbiddenSideEffects = [
  "business_write",
  "grant_consumption",
  "permit_issuance",
  "success_audit",
  "external_send",
];

export function inputValue(vector) {
  if (Object.hasOwn(vector.input, "raw_base64")) {
    return Buffer.from(vector.input.raw_base64, "base64");
  }
  return structuredClone(vector.input.value);
}

const generatedPreimageProperties = descriptorPreimageSchema.properties;
export const preimageFields = Object.freeze([...descriptorPreimageSchema.required]);
assert.equal(preimageFields.length, Object.keys(generatedPreimageProperties).length);
for (const field of preimageFields) {
  assert.equal(Object.hasOwn(generatedPreimageProperties, field), true);
}

export function preimageOf(value) {
  return Object.fromEntries(preimageFields.map((field) => [field, value[field]]));
}

export function goldenPreimage() {
  return structuredClone(vectorById.get("workload.golden.preimage").input.value);
}

export function goldenFull() {
  return structuredClone(vectorById.get("workload.golden.full-one-compact-shape").input.value);
}

export function hex(bytes) {
  return Buffer.from(bytes).toString("hex");
}

export function assertContractError(action, errorCode = "invalid_request") {
  assert.throws(
    action,
    (error) => {
      assert.ok(error instanceof ContractError, `expected ContractError, got ${error}`);
      assert.equal(error.error_code, errorCode);
      return true;
    },
  );
}

export function deepFreeze(value) {
  if (value !== null && typeof value === "object" && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const child of Object.values(value)) deepFreeze(child);
  }
  return value;
}
