import { evaluate, parse } from "@humanwhocodes/momoa";
import type { ValueNode } from "@humanwhocodes/momoa";

import { ContractError, invalidRequest } from "./errors.js";

const decoder = new TextDecoder("utf-8", { fatal: true });
const MAX_SAFE_INTEGER = 9007199254740991n;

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

export function assertCanonicalIntegerToken(token: string, strictMathematicalInteger = false): void {
  if (!strictMathematicalInteger && /[eE]/.test(token)) {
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
  if (value > MAX_SAFE_INTEGER || value < -MAX_SAFE_INTEGER) {
    throw invalidRequest("JSON integer is outside the RFC 8785 safe integer range");
  }
}

function checkNode(node: ValueNode, source: string, strictMathematicalInteger: boolean): void {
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
      assertCanonicalIntegerToken(token, strictMathematicalInteger);
      return;
    }
    case "Array":
      for (const element of node.elements) {
        checkNode(element.value, source, strictMathematicalInteger);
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
        checkNode(member.value, source, strictMathematicalInteger);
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

export function topLevelOperationCandidates(raw: Uint8Array): string[] {
  try {
    const source = decoder.decode(raw);
    const document = parse(source, { ranges: true });
    if (document.body.type !== "Object") return [];
    const operations: string[] = [];
    for (const member of document.body.members) {
      if (
        member.name.type === "String"
        && member.name.value === "operation"
        && member.value.type === "String"
      ) {
        operations.push(member.value.value);
      }
    }
    return operations;
  } catch {
    return [];
  }
}

export function parseJson(
  raw: Uint8Array,
  options: { readonly strictMathematicalIntegers?: boolean } = {},
): unknown {
  try {
    const source = decoder.decode(raw);
    const document = parse(source, { ranges: true });
    checkNode(document.body, source, options.strictMathematicalIntegers === true);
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
