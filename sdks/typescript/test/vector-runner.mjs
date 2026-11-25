import { runVector as runConformanceVector } from "../dist/conformance.js";
import { runPolicyOperation } from "../dist/policy.js";

const POLICY_OPERATIONS = new Set([
  "authorization_data_scope_validate",
  "data_scope_compile",
  "data_scope_digest",
  "delegation_constraints_validate",
  "hook_expression_validate",
  "policy_bundle_compile",
  "policy_bundle_validate",
  "policy_composition_digest",
  "policy_decision",
  "policy_expr_validate",
  "policy_fragment_digest",
  "policy_head_validate",
  "policy_rbac_compile",
  "policy_rbac_inputs_digest",
  "policy_scope_validate",
  "policy_source_digest",
]);

export function runVector(vector) {
  if (POLICY_OPERATIONS.has(vector.operation)) {
    return { vector_id: vector.vector_id, ...runPolicyOperation(vector.operation, vector.input.value) };
  }
  return runConformanceVector(vector);
}
