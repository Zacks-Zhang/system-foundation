import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  compileDataScope,
  compilePolicyBundle,
  evaluatePolicyBundle,
  runPolicyOperation,
  validatePolicyScope,
} from "../dist/index.js";

const repositoryRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const argumentsMap = new Map();
for (let index = 2; index < process.argv.length; index += 2) {
  const key = process.argv[index];
  const value = process.argv[index + 1];
  if (key === "--catalog" || key === "--vector") argumentsMap.set(key, value);
}
const probeMode = argumentsMap.size > 0;
if (probeMode && !argumentsMap.has("--catalog") || probeMode && !argumentsMap.has("--vector")) {
  throw new Error("policy probe requires --catalog and --vector");
}
const vectorDocument = JSON.parse(
  readFileSync(
    argumentsMap.get("--vector") ?? path.join(repositoryRoot, "contract/generated/vectors/policy.json"),
    "utf8",
  ),
);
if (probeMode) {
  const catalog = JSON.parse(readFileSync(argumentsMap.get("--catalog"), "utf8"));
  if (catalog.catalog_digest !== vectorDocument.catalog_digest) {
    throw new Error("policy vector catalog binding mismatch");
  }
  console.log(JSON.stringify(vectorDocument.vectors.map((vector) => ({
    vector_id: vector.vector_id,
    ...runPolicyOperation(vector.operation, vector.input.value),
  }))));
}
if (!probeMode) {
const byId = new Map(vectorDocument.vectors.map((vector) => [vector.vector_id, vector]));
const compileVector = byId.get("policy.bundle.accept.compile");
const allowVector = byId.get("policy.decision.accept.allow");
if (compileVector === undefined || allowVector === undefined) {
  throw new Error("policy example vectors are missing");
}

const scope = validatePolicyScope(compileVector.input.value.scope);
const compiled = compilePolicyBundle(compileVector.input.value);
const decision = evaluatePolicyBundle(allowVector.input.value.value, {
  environment: allowVector.input.value.environment,
  effectiveNow: allowVector.input.value.effective_now,
  resourceAttributeTypes: allowVector.input.value.resource_attribute_types,
});
const dataScopeVector = byId.get("policy.ds.compile.accept");
const dataScopePlan = compileDataScope(dataScopeVector.input.value.value, {
  fieldMapping: dataScopeVector.input.value.field_mapping,
  resourceAttributeTypes: dataScopeVector.input.value.resource_attribute_types,
  availableFeatures: dataScopeVector.input.value.available_features,
  expectedResourceType: dataScopeVector.input.value.expected_resource_type,
  expectedPolicyRevision: dataScopeVector.input.value.expected_policy_revision,
  operations: dataScopeVector.input.value.operations,
});
console.log(JSON.stringify({
  scope_key: scope.scope_key,
  policy_digest: compiled.digest,
  decision: decision.output.decision,
  decision_digest: decision.digest,
  data_scope_digest: dataScopePlan.digest,
  probe_allow: runPolicyOperation("policy_decision", allowVector.input.value),
}, null, 2));
}
