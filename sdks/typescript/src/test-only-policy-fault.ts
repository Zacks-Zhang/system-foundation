import { createPolicyOperationDispatcher, executePolicyOperation } from "./policy.js";
import type { PolicyOperationResult } from "./_generated/index.js";

/**
 * Test-only runtime-fault entry for the oracle and unit tests; this module is
 * excluded from the npm package and is never imported by production code.
 * A non-empty fault makes the dispatcher raise after schema, aggregate-structure
 * and budget validation and before any semantic evaluation, which maps to the
 * rejected `internal` result. An empty fault dispatches through the public
 * entry unchanged.
 */
export function executePolicyOperationWithRuntimeFault(
  rawBytes: Uint8Array,
  fault: string | null | undefined,
): PolicyOperationResult {
  if (typeof fault !== "string" || fault.length === 0) {
    return executePolicyOperation(rawBytes);
  }
  return createPolicyOperationDispatcher(() => {
    throw new Error(`injected policy runtime fault: ${fault}`);
  })(rawBytes);
}
