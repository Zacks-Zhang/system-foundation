// Executable Fence / Approval / Permit reference example and L0 vector probe.
import { readFile } from "node:fs/promises";

import { ContractError, canonicalize, executeFenceApprovalOperation } from "../dist/index.js";

function option(args, name) {
  const index = args.indexOf(name);
  return index < 0 ? undefined : args[index + 1];
}

const args = process.argv.slice(2);
const catalogPath = option(args, "--catalog");
const vectorPath = option(args, "--vector");
if ((catalogPath === undefined) !== (vectorPath === undefined)) {
  throw new Error("--catalog and --vector must be supplied together");
}
if (vectorPath === undefined) {
  process.stdout.write(Buffer.from(canonicalize({ contract_version: "1.0", surface: "fence-approval", production_integration: "UNCOVERED" })).toString("utf8") + "\n");
} else {
  const catalog = JSON.parse(await readFile(catalogPath, "utf8"));
  const document = JSON.parse(await readFile(vectorPath, "utf8"));
  if (
    document.machine_identity?.algorithm !== catalog.machine_identity?.algorithm
    || document.machine_identity?.digest !== catalog.machine_identity?.digest
    || document.generation_profile?.profile_schema !== catalog.generation_profile?.profile_schema
    || document.generation_profile?.profile_version !== catalog.generation_profile?.profile_version
    || document.generation_profile?.digest !== catalog.generation_profile?.digest
    || document.test_only !== true
  ) {
    throw new ContractError("invalid_request", "S07 vector catalog binding or test-only marker mismatch");
  }
  const results = document.vectors.map((vector) => {
    const result = { vector_id: vector.vector_id, accepted: true, error_code: null, canonical_hex: null, digest: null };
    try {
      const material = executeFenceApprovalOperation(vector.operation, {
        ...vector.input,
        signer: () => "fixture.signature.part",
      });
      result.canonical_hex = Buffer.from(material.canonical).toString("hex");
      result.digest = material.digest;
    } catch (error) {
      if (!(error instanceof ContractError)) throw error;
      result.accepted = false;
      result.error_code = error.error_code;
    }
    return result;
  });
  process.stdout.write(Buffer.from(canonicalize(results)).toString("utf8") + "\n");
}
