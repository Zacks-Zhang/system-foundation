import type {
  PublicKeyJwk,
  WorkloadRegistrationTrustView,
} from "./jws.js";
import { ContractError, invalidRequest } from "./errors.js";

const PROFILE = "fc01b-independent-test-only-trust-view-v1";
const TIME = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/;
const KEY_FIELDS = [
  "test_only",
  "kid",
  "root_id",
  "issuer",
  "usages",
  "public_key_jwk",
  "not_before",
  "valid_until",
  "state",
  "key_revision",
];

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function exactKeys(value: Record<string, unknown>, expected: readonly string[]): boolean {
  const actual = Object.keys(value);
  return actual.length === expected.length && expected.every((key) => Object.hasOwn(value, key));
}

export function parseTestTime(value: unknown): Date {
  if (typeof value !== "string" || !TIME.test(value)) {
    throw invalidRequest("test-only time must use YYYY-MM-DDTHH:mm:ss.sssZ");
  }
  const milliseconds = Date.parse(value);
  if (!Number.isFinite(milliseconds) || new Date(milliseconds).toISOString() !== value) {
    throw invalidRequest("invalid test-only time");
  }
  return new Date(milliseconds);
}

/** Local fixture adapter for vectors only; this module is excluded from the npm package. */
export class TestOnlyTrustView implements WorkloadRegistrationTrustView {
  readonly #keys = new Map<string, Record<string, unknown>>();

  constructor(value: unknown) {
    if (!isRecord(value) || !exactKeys(value, ["test_only", "profile", "warning", "keys"])) {
      throw invalidRequest("test-only trust view has forbidden or missing members");
    }
    if (value.test_only !== true || value.profile !== PROFILE) {
      throw invalidRequest("test-only trust profile marker is required");
    }
    if (typeof value.warning !== "string" || !value.warning.includes("not a production TrustBundle")) {
      throw invalidRequest("test-only trust warning is required");
    }
    if (!Array.isArray(value.keys) || value.keys.length === 0) {
      throw invalidRequest("test-only trust keys must be non-empty");
    }
    for (const entry of value.keys) {
      if (!isRecord(entry) || !exactKeys(entry, KEY_FIELDS) || entry.test_only !== true) {
        throw invalidRequest("test-only SigningKey fixture is not closed");
      }
      if (typeof entry.kid !== "string" || this.#keys.has(entry.kid)) {
        throw invalidRequest("test-only SigningKey kid is invalid or duplicated");
      }
      if (!Array.isArray(entry.usages) || entry.usages.some((usage) => typeof usage !== "string")) {
        throw invalidRequest("test-only SigningKey usages must be strings");
      }
      this.#keys.set(entry.kid, entry);
    }
  }

  getWorkloadRegistrationKey(
    kid: string,
    context: { readonly issuer: string; readonly effectiveNow: Date },
  ): PublicKeyJwk {
    const entry = this.#keys.get(kid);
    if (entry === undefined) {
      throw new ContractError("unauthenticated", "unknown local test-only kid");
    }
    const notBefore = parseTestTime(entry.not_before).getTime();
    const validUntil = parseTestTime(entry.valid_until).getTime();
    const usages = entry.usages as readonly string[];
    if (
      entry.issuer !== context.issuer ||
      !usages.includes("CONTENT") ||
      usages.includes("ATTESTATION") ||
      usages.includes("FENCE_ATTESTATION") ||
      entry.state !== "ACTIVE" ||
      !(notBefore <= context.effectiveNow.getTime() && context.effectiveNow.getTime() < validUntil)
    ) {
      throw new ContractError(
        "unauthenticated",
        "test-only SigningKey is not eligible for Descriptor content verification",
      );
    }
    return entry.public_key_jwk as PublicKeyJwk;
  }
}
