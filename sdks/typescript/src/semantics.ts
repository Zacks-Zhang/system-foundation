import { Ajv2020 } from "ajv/dist/2020.js";
import type { ValidateFunction } from "ajv";
import addFormatsModule from "ajv-formats";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils.js";

import {
  descriptorPreimageSchema,
  descriptorSchema,
  generatedCatalog,
  problemSchema,
} from "./_generated/index.js";
import type {
  ProblemDetails,
  WorkloadRegistrationDescriptor,
  WorkloadRegistrationDescriptorPreimage,
} from "./_generated/index.js";
import { ContractError, invalidRequest } from "./errors.js";
import { canonicalize } from "./json.js";
import { parseJson } from "./raw.js";

const PREIMAGE_FIELDS: readonly string[] = [...descriptorPreimageSchema.required];
const PREIMAGE_PROPERTIES = Object.keys(descriptorPreimageSchema.properties);
if (
  new Set(PREIMAGE_FIELDS).size !== PREIMAGE_FIELDS.length ||
  PREIMAGE_FIELDS.length !== PREIMAGE_PROPERTIES.length ||
  PREIMAGE_PROPERTIES.some((field) => !PREIMAGE_FIELDS.includes(field))
) {
  throw new Error("generated descriptor preimage required/properties mismatch");
}
const MAX_REVISION = 18446744073709551615n;
const COMPACT = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;

// strictRequired is a same-subschema heuristic; Problem legally requires parent fields in allOf/then.
const ajv = new Ajv2020({
  allErrors: true,
  ownProperties: true,
  strict: true,
  strictRequired: false,
  validateFormats: true,
});
const addFormats = addFormatsModule.default;
addFormats(ajv);
for (const keyword of ["x-revision-max", "x-catalog-digest", "x-contract-version", "x-source-id"]) {
  ajv.addKeyword({ keyword, schemaType: "string", code: () => undefined });
}

const validatePreimageSchema: ValidateFunction = ajv.compile(descriptorPreimageSchema);
const validateFullSchema: ValidateFunction = ajv.compile(descriptorSchema);
const validateProblemSchema: ValidateFunction = ajv.compile(problemSchema);

export interface DescriptorValidationOptions {
  readonly full?: boolean;
}

export interface DescriptorDigestOptions {
  readonly domain?: string;
}

export interface CompatibilityInput {
  readonly contract_version: string;
  readonly reader_major: number;
  readonly reader_minor: number;
  readonly min_reader_minor: number;
  readonly required_features: readonly string[];
  readonly reader_features: readonly string[];
}

export interface CompatibilityResult {
  readonly accepted: boolean;
  readonly error_code: "invalid_request" | null;
  readonly reason: "major" | "minor" | "feature" | null;
}

export interface MapErrorInput {
  readonly cause: string;
  readonly request_id: string;
  readonly instance?: string | null;
  readonly detail?: string | null;
  readonly revision?: string | null;
  readonly retry_after_ms?: number | null;
  readonly object_level?: boolean;
  readonly idempotent?: boolean;
}

export interface MapErrorResult {
  readonly body: ProblemDetails;
  readonly headers: {
    readonly "Content-Type": "application/problem+json";
    readonly "X-Request-Id": string;
    readonly "X-Contract-Version": "1.0";
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function projectDescriptorPreimage(
  value: Readonly<Record<string, unknown>>,
): Record<string, unknown> {
  return Object.fromEntries(PREIMAGE_FIELDS.map((field) => [field, value[field]]));
}

function assertKeys(
  value: Record<string, unknown>,
  required: readonly string[],
  optional: readonly string[] = [],
): void {
  const actual = Object.keys(value).sort();
  if (
    required.some((key) => !Object.hasOwn(value, key)) ||
    actual.some((key) => !required.includes(key) && !optional.includes(key))
  ) {
    throw invalidRequest("input object has missing or unknown fields");
  }
}

function assertRevision(value: unknown): asserts value is string {
  if (
    typeof value !== "string" ||
    !/^(?:0|[1-9][0-9]*)$/.test(value) ||
    BigInt(value) > MAX_REVISION
  ) {
    throw invalidRequest("revision is outside the canonical uint64 string grammar");
  }
}

export function validateCompactShape(value: string): void {
  if (typeof value !== "string" || COMPACT.exec(value)?.[0] !== value) {
    throw invalidRequest("signature is not three-segment compact base64url");
  }
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  for (const segment of value.split(".")) {
    if (segment.length % 4 === 1) {
      throw invalidRequest("signature contains an impossible base64url length");
    }
    const finalLength = segment.length % 4;
    if (finalLength !== 0) {
      const last = segment[segment.length - 1];
      const bits = last === undefined ? -1 : alphabet.indexOf(last);
      const unusedBits = finalLength === 2 ? 4 : 2;
      if (bits < 0 || (bits & ((1 << unusedBits) - 1)) !== 0) {
        throw invalidRequest("signature base64url is not canonical");
      }
    }
  }
}

function schemaError(name: string, validator: ValidateFunction): ContractError {
  const first = validator.errors?.[0];
  const location = first?.instancePath || "<root>";
  return invalidRequest(`${name} validation failed at ${location}`);
}

export function validateDescriptor(
  value: unknown,
  options?: DescriptorValidationOptions & { readonly full?: false },
): WorkloadRegistrationDescriptorPreimage;
export function validateDescriptor(
  value: unknown,
  options: DescriptorValidationOptions & { readonly full: true },
): WorkloadRegistrationDescriptor;
export function validateDescriptor(
  value: unknown,
  options: DescriptorValidationOptions,
): WorkloadRegistrationDescriptorPreimage | WorkloadRegistrationDescriptor;
export function validateDescriptor(
  value: unknown,
  options: DescriptorValidationOptions = {},
): WorkloadRegistrationDescriptorPreimage | WorkloadRegistrationDescriptor {
  const parsed = value instanceof Uint8Array ? parseJson(value) : value;
  if (!isRecord(parsed)) {
    throw invalidRequest("Descriptor must be an object");
  }
  const full = options.full === true;
  const validator = full ? validateFullSchema : validatePreimageSchema;
  if (!validator(parsed)) {
    throw schemaError(full ? "WorkloadRegistrationDescriptor" : "WorkloadRegistrationDescriptorPreimage", validator);
  }
  assertRevision(parsed.registration_revision);
  if (full) {
    if (!Array.isArray(parsed.signatures)) {
      throw invalidRequest("signatures must be an array");
    }
    for (const signature of parsed.signatures) {
      if (typeof signature !== "string") {
        throw invalidRequest("signature must be a string");
      }
      validateCompactShape(signature);
    }
    const preimage = projectDescriptorPreimage(parsed);
    if (parsed.descriptor_digest !== descriptorDigest(preimage)) {
      throw new ContractError("integrity_error", "descriptor_digest does not match the closed preimage");
    }
  }
  return parsed as WorkloadRegistrationDescriptorPreimage | WorkloadRegistrationDescriptor;
}

export function descriptorDigest(
  value: unknown,
  options: DescriptorDigestOptions = {},
): string {
  const preimage = validateDescriptor(value);
  const expectedDomain = generatedCatalog.workload_digest_domain;
  const actualDomain = options.domain === undefined ? expectedDomain : options.domain;
  if (actualDomain !== expectedDomain) {
    throw new ContractError("integrity_error", "Workload descriptor digest domain mismatch");
  }
  return descriptorDigestFromPayload(canonicalize(preimage));
}

/** Hash the original canonical JWS payload, without serializing it a second time. */
export function descriptorDigestFromPayload(payload: Uint8Array): string {
  const domain = utf8ToBytes(generatedCatalog.workload_digest_domain);
  const input = new Uint8Array(domain.length + 1 + payload.length);
  input.set(domain, 0);
  input[domain.length] = 0;
  input.set(payload, domain.length + 1);
  return `sha256:${bytesToHex(sha256(input))}`;
}

function assertReaderInteger(value: unknown): asserts value is number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw invalidRequest("reader versions must be non-negative safe integers");
  }
}

function assertFeatures(value: unknown, name: string): asserts value is string[] {
  if (!Array.isArray(value)) {
    throw invalidRequest(`${name} must be a string array`);
  }
  for (let index = 0; index < value.length; index += 1) {
    if (!Object.hasOwn(value, index) || typeof value[index] !== "string") {
      throw invalidRequest(`${name} must be a dense string array`);
    }
    const item = value[index];
    if (item.length === 0 || item.toLowerCase() !== item) {
      throw invalidRequest("feature names must be non-empty and contain no uppercase characters");
    }
  }
  if (new Set(value).size !== value.length) {
    throw invalidRequest("feature arrays must be unique");
  }
}

export function checkCompatibility(input: CompatibilityInput): CompatibilityResult {
  if (!isRecord(input)) {
    throw invalidRequest("compatibility input must be an object");
  }
  assertKeys(input, [
    "contract_version",
    "reader_major",
    "reader_minor",
    "min_reader_minor",
    "required_features",
    "reader_features",
  ]);
  if (typeof input.contract_version !== "string" || !/^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$/.test(input.contract_version)) {
    throw invalidRequest("contract_version is not canonical major.minor");
  }
  assertReaderInteger(input.reader_major);
  assertReaderInteger(input.reader_minor);
  assertReaderInteger(input.min_reader_minor);
  if (input.min_reader_minor > 65535) {
    throw invalidRequest("min_reader_minor exceeds 65535");
  }
  assertFeatures(input.required_features, "required_features");
  assertFeatures(input.reader_features, "reader_features");

  const major = input.contract_version.split(".")[0];
  if (major === undefined) {
    throw invalidRequest("contract_version is not canonical major.minor");
  }
  if (BigInt(input.reader_major) !== BigInt(major)) {
    return { accepted: false, error_code: "invalid_request", reason: "major" };
  }
  if (input.reader_minor < input.min_reader_minor) {
    return { accepted: false, error_code: "invalid_request", reason: "minor" };
  }
  const readerFeatures = new Set(input.reader_features);
  for (const feature of input.required_features) {
    if (!readerFeatures.has(feature)) {
      return { accepted: false, error_code: "invalid_request", reason: "feature" };
    }
  }
  return { accepted: true, error_code: null, reason: null };
}

export function mapError(input: MapErrorInput): MapErrorResult {
  if (!isRecord(input)) {
    throw invalidRequest("Problem input must be an object");
  }
  assertKeys(
    input,
    ["cause", "request_id"],
    ["instance", "detail", "revision", "retry_after_ms", "object_level", "idempotent"],
  );
  const objectLevel = input.object_level === undefined ? false : input.object_level;
  const idempotent = input.idempotent === undefined ? false : input.idempotent;
  if (typeof objectLevel !== "boolean" || typeof idempotent !== "boolean") {
    throw invalidRequest("object_level and idempotent must be boolean");
  }

  let errorCode = input.cause;
  let instance = input.instance;
  let detail = input.detail;
  let revision = input.revision;
  let retryAfterMs = input.retry_after_ms;
  if (
    objectLevel &&
    ["forbidden", "not_found", "cross_tenant", "approval_required", "grant_invalid"].includes(errorCode)
  ) {
    errorCode = "not_found";
    detail = "not_found";
    revision = null;
    retryAfterMs = null;
    instance = instance ?? "urn:omni:request:not_found";
  }
  const mapping = generatedCatalog.problem_errors.find((entry) => entry.error_code === errorCode);
  if (!mapping) {
    throw invalidRequest("unknown public Problem error_code");
  }
  const retryable = mapping.retryable === "idempotent" ? idempotent : mapping.retryable;
  if (typeof retryable !== "boolean") {
    throw invalidRequest("invalid retryable mapping");
  }
  if (retryAfterMs != null && !(retryable || errorCode === "rate_limited")) {
    throw invalidRequest("retry_after_ms is only valid for retryable or rate-limited errors");
  }
  if (revision != null) {
    assertRevision(revision);
  }
  const body = {
    type: `urn:omni:error:foundation:${errorCode}`,
    title: errorCode,
    status: mapping.status,
    detail: detail ?? errorCode,
    instance: instance ?? `urn:omni:request:${errorCode}`,
    contract_version: "1.0",
    error_code: errorCode,
    request_id: input.request_id,
    retryable,
    revision: revision ?? null,
    retry_after_ms: retryAfterMs ?? null,
    outcome_unknown: errorCode === "outcome_unknown" && !idempotent,
  };
  if (!validateProblemSchema(body)) {
    throw schemaError("Problem", validateProblemSchema);
  }
  return {
    body: body as ProblemDetails,
    headers: {
      "Content-Type": "application/problem+json",
      "X-Request-Id": input.request_id,
      "X-Contract-Version": "1.0",
    },
  };
}
