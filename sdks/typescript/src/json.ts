import canonicalizeJson from "canonicalize";

import { ContractError, invalidRequest } from "./errors.js";
import { assertJsonValueForRaw, parseJson } from "./raw.js";

const encoder = new TextEncoder();

export function canonicalize(value: unknown): Uint8Array {
  try {
    const json = value instanceof Uint8Array ? parseJson(value) : value;
    assertJsonValueForRaw(json);
    const serialized = canonicalizeJson(json);
    if (serialized === undefined) throw invalidRequest("value cannot be serialized with RFC 8785");
    return encoder.encode(serialized);
  } catch (error) {
    if (error instanceof ContractError) throw error;
    throw invalidRequest("value cannot be serialized with RFC 8785");
  }
}

export function canonicalHex(value: unknown): string {
  return Array.from(canonicalize(value), (byte) => byte.toString(16).padStart(2, "0")).join("");
}
