import { evaluate, parse } from "@humanwhocodes/momoa";
import type { ValueNode } from "@humanwhocodes/momoa";

import { ContractError, invalidRequest } from "./errors.js";

// `ignoreBOM: true` keeps a leading U+FEFF in the decoded text so a BOM-prefixed
// document is rejected as malformed JSON, exactly like the Contract and Python parsers.
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const MAX_SAFE_INTEGER = 9007199254740991;
const MAX_SAFE_INTEGER_BIGINT = 9007199254740991n;
const NUMBER_TOKEN = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;

export function assertUnicodeScalars(value: string): void {
  for (let index = 0; index < value.length; index += 1) {
    const unit = value.charCodeAt(index);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        throw invalidRequest("lone UTF-16 surrogate is not a Unicode scalar sequence");
      }
      index += 1;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      throw invalidRequest("lone UTF-16 surrogate is not a Unicode scalar sequence");
    }
  }
}

function assertNoCallableToJson(value: object): void {
  for (let current: object | null = value; current !== null; current = Object.getPrototypeOf(current)) {
    const descriptor = Object.getOwnPropertyDescriptor(current, "toJSON");
    if (descriptor && (!("value" in descriptor) || typeof descriptor.value === "function")) {
      throw invalidRequest("callable or accessor toJSON is not part of the JSON data model");
    }
  }
}

function jsonDataProperty(value: object, key: PropertyKey): PropertyDescriptor {
  const descriptor = Object.getOwnPropertyDescriptor(value, key);
  if (!descriptor?.enumerable || !("value" in descriptor)) {
    throw invalidRequest("JSON properties must be enumerable data properties");
  }
  return descriptor;
}

function assertJsonValue(value: unknown, ancestors: Set<object>): void {
  if (value === null || typeof value === "boolean") return;
  if (typeof value === "string") {
    assertUnicodeScalars(value);
    return;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw invalidRequest("non-finite numbers cannot be canonicalized");
    return;
  }
  if (typeof value !== "object") throw invalidRequest("value is not part of the JSON data model");
  if (ancestors.has(value)) throw invalidRequest("cyclic values cannot be canonicalized");

  ancestors.add(value);
  assertNoCallableToJson(value);
  if (Array.isArray(value)) {
    if (Reflect.ownKeys(value).length !== value.length + 1) {
      throw invalidRequest("arrays must be dense and have no extra properties");
    }
    for (let index = 0; index < value.length; index += 1) {
      const descriptor = jsonDataProperty(value, index);
      assertJsonValue(descriptor.value, ancestors);
    }
  } else {
    const prototype: unknown = Object.getPrototypeOf(value);
    if (prototype !== Object.prototype && prototype !== null) {
      throw invalidRequest("only plain JSON objects can be canonicalized");
    }
    for (const key of Reflect.ownKeys(value)) {
      if (typeof key !== "string") throw invalidRequest("symbol object keys cannot be canonicalized");
      const descriptor = jsonDataProperty(value, key);
      assertUnicodeScalars(key);
      assertJsonValue(descriptor.value, ancestors);
    }
  }
  ancestors.delete(value);
}

export function assertJsonValueForRaw(value: unknown): void {
  assertJsonValue(value, new Set<object>());
}

// Policy request policy: a JSON number is accepted only when the IEEE-754 value
// it parses to is finite and within the RFC 8785 safe range. The decision uses the
// parsed value, never an "is this token an integer" predicate, so 9007199254740991.5
// (which rounds to 2^53) is rejected exactly like the integer token 9007199254740992.
export function assertSafeNumberToken(token: string): void {
  const value = Number(token);
  if (!Number.isFinite(value) || Math.abs(value) > MAX_SAFE_INTEGER) {
    throw invalidRequest("JSON number is outside the RFC 8785 safe range");
  }
}

// Default policy for contract artifacts and the frozen RFC 8785 vectors: a token
// whose mathematical value is an integer beyond the safe range is rejected, while
// non-integral tokens keep their IEEE-754 value for JCS serialization.
function assertCanonicalIntegerToken(token: string): void {
  if (/[eE]/.test(token)) {
    const exponent = /[eE]([+-]?\d+)$/.exec(token)?.[1];
    if (exponent === undefined || BigInt(exponent) !== 0n) return;
  }
  const match = /^(-?)(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/.exec(token);
  if (!match) throw invalidRequest("JSON number token is not canonical");
  const sign = match[1] ?? "";
  const integerPart = match[2] ?? "";
  const fractionPart = match[3] ?? "";
  const exponentPart = match[4] ?? "0";
  const digits = `${integerPart}${fractionPart}`.replace(/^0+/, "") || "0";
  if (digits === "0") return;

  let exponent: bigint;
  try {
    exponent = BigInt(exponentPart);
  } catch {
    throw invalidRequest("JSON number exponent is invalid");
  }
  const effectiveExponent = exponent - BigInt(fractionPart.length);
  let integerDigits: string;
  if (effectiveExponent >= 0n) {
    if (BigInt(digits.length) + effectiveExponent > 16n) {
      throw invalidRequest("JSON integer is outside the RFC 8785 safe integer range");
    }
    integerDigits = digits + "0".repeat(Number(effectiveExponent));
  } else {
    const removedDigits = -effectiveExponent;
    if (removedDigits >= BigInt(digits.length)) return;
    const keep = digits.length - Number(removedDigits);
    if (!/^0*$/.test(digits.slice(keep))) return;
    integerDigits = digits.slice(0, keep);
  }

  const value = BigInt(sign + integerDigits);
  if (value > MAX_SAFE_INTEGER_BIGINT || value < -MAX_SAFE_INTEGER_BIGINT) {
    throw invalidRequest("JSON integer is outside the RFC 8785 safe integer range");
  }
}

function checkNode(node: ValueNode, source: string, safeNumberRange: boolean): void {
  switch (node.type) {
    case "String":
      assertUnicodeScalars(node.value);
      return;
    case "Number": {
      if (!node.range) {
        throw invalidRequest("number token range is unavailable");
      }
      const token = source.slice(node.range[0], node.range[1]);
      if (!Number.isFinite(node.value)) {
        throw invalidRequest("JSON number overflowed to a non-finite value");
      }
      if (safeNumberRange) assertSafeNumberToken(token);
      else assertCanonicalIntegerToken(token);
      return;
    }
    case "Array":
      for (const element of node.elements) {
        checkNode(element.value, source, safeNumberRange);
      }
      return;
    case "Object": {
      const keys = new Set<string>();
      for (const member of node.members) {
        if (member.name.type !== "String") {
          throw invalidRequest("JSON object member name must be a string");
        }
        assertUnicodeScalars(member.name.value);
        if (keys.has(member.name.value)) {
          throw invalidRequest("duplicate object key");
        }
        keys.add(member.name.value);
        checkNode(member.value, source, safeNumberRange);
      }
      return;
    }
    case "Boolean":
    case "Null":
      return;
    default:
      throw invalidRequest("non-JSON AST value");
  }
}

function isWhitespace(code: number): boolean {
  return code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d;
}

function isHexDigit(code: number): boolean {
  return (code >= 0x30 && code <= 0x39) || (code >= 0x41 && code <= 0x46) || (code >= 0x61 && code <= 0x66);
}

function skipWhitespace(source: string, start: number): number {
  let index = start;
  while (index < source.length && isWhitespace(source.charCodeAt(index))) index += 1;
  return index;
}

// Returns the index just past the closing quote of one strict JSON string, or -1.
function scanJsonString(source: string, start: number): number {
  let index = start + 1;
  while (index < source.length) {
    const code = source.charCodeAt(index);
    if (code === 0x22) return index + 1;
    if (code === 0x5c) {
      const escape = source.charCodeAt(index + 1);
      if (escape === 0x75) {
        for (let offset = 2; offset <= 5; offset += 1) {
          if (!isHexDigit(source.charCodeAt(index + offset))) return -1;
        }
        index += 6;
        continue;
      }
      if (
        escape === 0x22 || escape === 0x5c || escape === 0x2f || escape === 0x62
        || escape === 0x66 || escape === 0x6e || escape === 0x72 || escape === 0x74
      ) {
        index += 2;
        continue;
      }
      return -1;
    }
    if (code < 0x20) return -1;
    index += 1;
  }
  return -1;
}

function decodeJsonString(source: string, start: number, end: number): string | null {
  try {
    return JSON.parse(source.slice(start, end)) as string;
  } catch {
    return null;
  }
}

// Returns the index just past one strict JSON value, or -1. Containers are skipped
// with an explicit bracket stack; brackets inside strings never count.
function skipJsonValue(source: string, start: number): number {
  const code = source.charCodeAt(start);
  if (code === 0x22) return scanJsonString(source, start);
  if (code === 0x7b || code === 0x5b) {
    const stack: number[] = [code];
    let index = start + 1;
    while (index < source.length && stack.length > 0) {
      const current = source.charCodeAt(index);
      if (current === 0x22) {
        index = scanJsonString(source, index);
        if (index < 0) return -1;
        continue;
      }
      if (current === 0x7b || current === 0x5b) {
        stack.push(current);
      } else if (current === 0x7d || current === 0x5d) {
        const opening = stack.pop();
        if (opening !== (current === 0x7d ? 0x7b : 0x5b)) return -1;
      }
      index += 1;
    }
    return stack.length === 0 ? index : -1;
  }
  NUMBER_TOKEN.lastIndex = start;
  if (NUMBER_TOKEN.exec(source) !== null) return NUMBER_TOKEN.lastIndex;
  for (const literal of ["true", "false", "null"]) {
    if (source.startsWith(literal, start)) return start + literal.length;
  }
  return -1;
}

// Bounded raw-prefix identity scan. Walks the top-level object once, never
// re-reads a byte and stops at the first "operation" member. It only produces
// error metadata for rejected results; it never routes or executes anything.
// Any deviation from strict JSON grammar (BOM, invalid UTF-8, non-string
// operation value, NaN/Infinity, raw NUL, unterminated input) yields null.
export function topLevelOperationIdentity(raw: Uint8Array): string | null {
  let source: string;
  try {
    source = decoder.decode(raw);
  } catch {
    return null;
  }
  if (source.charCodeAt(0) === 0xfeff) return null;
  let index = skipWhitespace(source, 0);
  if (source.charCodeAt(index) !== 0x7b) return null;
  index += 1;
  while (index < source.length) {
    index = skipWhitespace(source, index);
    while (source.charCodeAt(index) === 0x2c) index = skipWhitespace(source, index + 1);
    if (index >= source.length || source.charCodeAt(index) === 0x7d) return null;
    if (source.charCodeAt(index) !== 0x22) return null;
    const keyEnd = scanJsonString(source, index);
    if (keyEnd < 0) return null;
    const key = decodeJsonString(source, index, keyEnd);
    if (key === null) return null;
    index = skipWhitespace(source, keyEnd);
    if (source.charCodeAt(index) !== 0x3a) return null;
    index = skipWhitespace(source, index + 1);
    if (key === "operation") {
      if (source.charCodeAt(index) !== 0x22) return null;
      const valueEnd = scanJsonString(source, index);
      if (valueEnd < 0) return null;
      return decodeJsonString(source, index, valueEnd);
    }
    index = skipJsonValue(source, index);
    if (index < 0) return null;
  }
  return null;
}

export function parseJson(
  raw: Uint8Array,
  options: { readonly safeNumberRange?: boolean } = {},
): unknown {
  try {
    const source = decoder.decode(raw);
    const document = parse(source, { ranges: true });
    checkNode(document.body, source, options.safeNumberRange === true);
    const value: unknown = evaluate(document);
    assertJsonValueForRaw(value);
    return value;
  } catch (error) {
    if (error instanceof ContractError) {
      throw error;
    }
    throw invalidRequest("malformed JSON input");
  }
}
