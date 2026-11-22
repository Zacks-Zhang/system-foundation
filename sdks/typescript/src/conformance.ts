import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils.js";

import { generatedCatalog } from "./_generated/index.js";
import { ContractError, invalidRequest } from "./errors.js";
import {
  signWorkloadRegistrationDescriptor,
  verifyWorkloadRegistrationDescriptor,
} from "./jws.js";
import type {
  SignWorkloadRegistrationOptions,
  VerifyWorkloadRegistrationOptions,
} from "./jws.js";
import { canonicalHex, canonicalize } from "./json.js";
import { parseJson } from "./raw.js";
import {
  checkCompatibility,
  descriptorDigest,
  mapError,
  projectDescriptorPreimage,
  validateDescriptor,
} from "./semantics.js";
import type { CompatibilityInput, MapErrorInput } from "./semantics.js";
import { parseTestTime, TestOnlyTrustView } from "./test-only-trust.js";
import { registrationFactsDigest, validateRegistrationFacts } from "./index.js";

interface Expected {
  readonly accepted: boolean;
  readonly error_code: string | null;
  readonly canonical_hex?: string;
  readonly digest?: string;
  readonly digest_not_equal?: string;
  readonly jws?: readonly string[];
  readonly verified_kids?: readonly string[];
}

interface Vector {
  readonly vector_id: string;
  readonly operation: string;
  readonly form?: string;
  readonly domain?: string;
  readonly input: Record<string, unknown>;
  readonly expected: Expected;
  readonly forbidden_side_effects: readonly string[];
}

interface ProbeResult {
  readonly vector_id: string;
  readonly canonical_hex: string | null;
  readonly digest: string | null;
  readonly accepted: boolean;
  readonly error_code: string | null;
  readonly jws?: readonly string[] | null;
  readonly verified_kids?: readonly string[] | null;
}

const FORBIDDEN_SIDE_EFFECTS = [
  "business_write",
  "grant_consumption",
  "permit_issuance",
  "success_audit",
  "external_send",
];
function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asVector(value: unknown): Vector {
  if (
    !isRecord(value) ||
    typeof value.vector_id !== "string" ||
    typeof value.operation !== "string" ||
    !isRecord(value.input) ||
    !isRecord(value.expected) ||
    typeof value.expected.accepted !== "boolean" ||
    !(typeof value.expected.error_code === "string" || value.expected.error_code === null) ||
    !Array.isArray(value.forbidden_side_effects) ||
    value.forbidden_side_effects.length !== FORBIDDEN_SIDE_EFFECTS.length ||
    value.forbidden_side_effects.some((item, index) => item !== FORBIDDEN_SIDE_EFFECTS[index])
  ) {
    throw invalidRequest("invalid vector shape");
  }
  return value as unknown as Vector;
}

function decodeBase64(value: unknown): Uint8Array {
  if (
    typeof value !== "string" ||
    value.length % 4 !== 0 ||
    !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)
  ) {
    throw invalidRequest("vector raw_base64 is invalid");
  }
  const decoded = Buffer.from(value, "base64");
  if (decoded.toString("base64") !== value) {
    throw invalidRequest("vector raw_base64 is not canonical");
  }
  return decoded;
}

function vectorInput(vector: Vector): unknown {
  const hasValue = Object.hasOwn(vector.input, "value");
  const hasRaw = Object.hasOwn(vector.input, "raw_base64");
  if (hasValue === hasRaw) {
    throw invalidRequest("vector requires exactly one input representation");
  }
  return hasValue ? vector.input.value : parseJson(decodeBase64(vector.input.raw_base64));
}

function assertExpected(result: ProbeResult, expected: Expected): ProbeResult {
  if (result.accepted !== expected.accepted || result.error_code !== expected.error_code) {
    throw new Error(`vector acceptance or error mismatch: ${result.vector_id}`);
  }
  if (expected.canonical_hex !== undefined && result.canonical_hex !== expected.canonical_hex) {
    throw new Error(`vector canonical bytes mismatch: ${result.vector_id}`);
  }
  if (expected.digest !== undefined && result.digest !== expected.digest) {
    throw new Error(`vector digest mismatch: ${result.vector_id}`);
  }
  if (expected.digest_not_equal !== undefined && result.digest === expected.digest_not_equal) {
    throw new Error(`vector digest unexpectedly equal: ${result.vector_id}`);
  }
  if (expected.jws !== undefined) {
    if (result.jws === null || result.jws === undefined ||
        result.jws.length !== expected.jws.length ||
        result.jws.some((value, index) => value !== expected.jws?.[index])) {
      throw new Error(`vector JWS mismatch: ${result.vector_id}`);
    }
  }
  if (expected.verified_kids !== undefined) {
    if (result.verified_kids === null || result.verified_kids === undefined ||
        result.verified_kids.length !== expected.verified_kids.length ||
        result.verified_kids.some((value, index) => value !== expected.verified_kids?.[index])) {
      throw new Error(`vector verified kids mismatch: ${result.vector_id}`);
    }
  }
  if (!result.accepted && "jws" in result) {
    if (result.jws !== null || result.verified_kids !== null) {
      throw new Error(`rejected JWS vector retained a partial projection: ${result.vector_id}`);
    }
  }
  return result;
}

function accepted(vector: Vector, canonical: Uint8Array | null, digest: string | null): ProbeResult {
  return {
    vector_id: vector.vector_id,
    canonical_hex: canonical === null ? null : bytesToHex(canonical),
    digest,
    accepted: true,
    error_code: null,
  };
}

function rejected(vector: Vector, error: ContractError): ProbeResult {
  const result: ProbeResult = {
    vector_id: vector.vector_id,
    canonical_hex: null,
    digest: null,
    accepted: false,
    error_code: error.error_code,
  };
  if (vector.operation === "workload_jws_sign" || vector.operation === "workload_jws_verify") {
    return { ...result, jws: null, verified_kids: null };
  }
  return result;
}

function execute(vector: Vector): ProbeResult {
  try {
    if (vector.operation === "jcs") {
      return assertExpected(accepted(vector, canonicalize(vectorInput(vector)), null), vector.expected);
    }
    if (vector.operation === "descriptor") {
      const full = vector.form === "full";
      const validated = full
        ? validateDescriptor(vectorInput(vector), { full: true })
        : validateDescriptor(vectorInput(vector));
      const preimage = projectDescriptorPreimage(validated as unknown as Record<string, unknown>);
      return assertExpected(
        accepted(vector, canonicalize(preimage), descriptorDigest(preimage)),
        vector.expected,
      );
    }
    if (vector.operation === "digest") {
      const value = vectorInput(vector);
      const digest = descriptorDigest(
        value,
        vector.domain === undefined ? {} : { domain: vector.domain },
      );
      return assertExpected(accepted(vector, canonicalize(value), digest), vector.expected);
    }
    if (vector.operation === "digest_without_separator") {
      const value = vectorInput(vector);
      validateDescriptor(value);
      const canonical = canonicalize(value);
      const domain = utf8ToBytes(generatedCatalog.workload_digest_domain);
      const input = new Uint8Array(domain.length + canonical.length);
      input.set(domain);
      input.set(canonical, domain.length);
      const wrongDigest = `sha256:${bytesToHex(sha256(input))}`;
      if (wrongDigest === vector.expected.digest_not_equal) {
        throw new Error(`missing domain separator was not detected: ${vector.vector_id}`);
      }
      return assertExpected(
        {
          vector_id: vector.vector_id,
          canonical_hex: null,
          digest: null,
          accepted: false,
          error_code: "integrity_error",
        },
        vector.expected,
      );
    }
    if (vector.operation === "compatibility") {
      const compatibility = checkCompatibility(vector.input as unknown as CompatibilityInput);
      return assertExpected(
        {
          vector_id: vector.vector_id,
          canonical_hex: null,
          digest: null,
          accepted: compatibility.accepted,
          error_code: compatibility.error_code,
        },
        vector.expected,
      );
    }
    if (vector.operation === "problem") {
      mapError(vector.input as unknown as MapErrorInput);
      return assertExpected(accepted(vector, null, null), vector.expected);
    }
    if (
      vector.operation === "registration_facts_read" ||
      vector.operation === "registration_facts_execute"
    ) {
      const facts = validateRegistrationFacts(vectorInput(vector), {
        expectedManifestDigest: vector.input.expected_manifest_digest as string,
        expectedWorkloadId: vector.input.expected_workload_id as string,
        registrationFactsDigest: vector.input.registration_facts_digest as string,
        executable: vector.operation === "registration_facts_execute",
      });
      return assertExpected(
        accepted(vector, canonicalize(facts), registrationFactsDigest(facts)),
        vector.expected,
      );
    }
    if (vector.operation === "workload_jws_sign") {
      const descriptor = signWorkloadRegistrationDescriptor(vectorInput(vector), {
        privateKeyJwk: vector.input.test_only_private_jwk,
        kid: vector.input.kid,
        typ: vector.input.typ,
      } as SignWorkloadRegistrationOptions);
      return assertExpected({
        ...accepted(vector, canonicalize(projectDescriptorPreimage(descriptor)), descriptor.descriptor_digest),
        jws: descriptor.signatures,
        verified_kids: null,
      }, vector.expected);
    }
    if (vector.operation === "workload_jws_verify") {
      const verified = verifyWorkloadRegistrationDescriptor(vectorInput(vector), {
        trustView: new TestOnlyTrustView(vector.input.test_only_trust),
        issuer: vector.input.issuer,
        effectiveNow: parseTestTime(vector.input.effective_now),
      } as VerifyWorkloadRegistrationOptions);
      return assertExpected({
        ...accepted(vector, verified.payload, verified.descriptorDigest),
        jws: verified.descriptor.signatures,
        verified_kids: verified.verifiedKids,
      }, vector.expected);
    }
    throw invalidRequest(`untested vector operation: ${vector.operation}`);
  } catch (error) {
    if (error instanceof ContractError) {
      return assertExpected(rejected(vector, error), vector.expected);
    }
    throw error;
  }
}

function verifyCatalog(catalogPath: string, vectorPath: string, vectorBytes: Uint8Array): Record<string, unknown> {
  const catalog = parseJson(readFileSync(catalogPath));
  if (!isRecord(catalog) || canonicalHex(catalog) !== canonicalHex(generatedCatalog)) {
    throw invalidRequest("catalog identity does not match the generated contract");
  }
  const artifacts = catalog.artifacts;
  if (!Array.isArray(artifacts)) {
    throw invalidRequest("catalog artifacts must be an array");
  }
  const artifact = artifacts.find(
    (entry) =>
      isRecord(entry) &&
      entry.kind === "vectors" &&
      typeof entry.path === "string" &&
      resolve(dirname(catalogPath), entry.path) === vectorPath,
  );
  if (!isRecord(artifact) || artifact.sha256 !== `sha256:${bytesToHex(sha256(vectorBytes))}`) {
    throw invalidRequest("vector artifact identity or digest mismatch");
  }
  return artifact;
}

function argumentsOf(argv: readonly string[]): { catalog: string; vector: string } {
  if (argv.length !== 4) {
    throw invalidRequest("usage: conformance.js --catalog <path> --vector <path>");
  }
  const values = new Map<string, string>();
  for (let index = 0; index < argv.length; index += 2) {
    const flag = argv[index];
    const value = argv[index + 1];
    if ((flag !== "--catalog" && flag !== "--vector") || value === undefined || values.has(flag)) {
      throw invalidRequest("usage: conformance.js --catalog <path> --vector <path>");
    }
    values.set(flag, value);
  }
  const catalog = values.get("--catalog");
  const vector = values.get("--vector");
  if (catalog === undefined || vector === undefined) {
    throw invalidRequest("usage: conformance.js --catalog <path> --vector <path>");
  }
  return { catalog, vector };
}

function main(): ProbeResult[] {
  const args = argumentsOf(process.argv.slice(2));
  const catalogPath = resolve(args.catalog);
  const vectorPath = resolve(args.vector);
  const vectorBytes = readFileSync(vectorPath);
  const artifact = verifyCatalog(catalogPath, vectorPath, vectorBytes);
  const payload = parseJson(vectorBytes);
  if (
    !isRecord(payload) ||
    payload.catalog_digest !== generatedCatalog.catalog_digest ||
    payload.contract_version !== generatedCatalog.contract_version ||
    payload.vector_version !== generatedCatalog.vector_version ||
    payload.source_id !== artifact.source_id ||
    !Array.isArray(payload.vectors)
  ) {
    throw invalidRequest("vector envelope does not match the catalog");
  }
  const hasJws = payload.vectors.some(
    (item) => isRecord(item) && typeof item.operation === "string" && item.operation.startsWith("workload_jws_"),
  );
  if (hasJws && (payload.test_only !== true || payload.production_trust_bundle !== "UNCOVERED")) {
    throw invalidRequest("JWS vectors must be explicitly test-only with production trust uncovered");
  }
  return payload.vectors.map((value) => execute(asVector(value)));
}

try {
  const results = main();
  process.stdout.write(`${new TextDecoder().decode(canonicalize(results))}\n`);
} catch (error) {
  process.stderr.write(`conformance: ${error instanceof Error ? error.message : String(error)}\n`);
  process.exitCode = 1;
}
