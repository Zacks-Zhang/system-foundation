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

export function assertCanonicalIntegerToken(token: string): void {
  const value = BigInt(token);
  if (value > MAX_SAFE_INTEGER || value < -MAX_SAFE_INTEGER) {
    throw invalidRequest("JSON integer is outside the RFC 8785 safe integer range");
  }
}

function checkNode(node: ValueNode, source: string): void {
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
      if (!/[.eE]/.test(token)) {
        assertCanonicalIntegerToken(token);
      }
      return;
    }
    case "Array":
      for (const element of node.elements) {
        checkNode(element.value, source);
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
        checkNode(member.value, source);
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

export function parseJson(raw: Uint8Array): unknown {
  try {
    const source = decoder.decode(raw);
    const document = parse(source, { ranges: true });
    checkNode(document.body, source);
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
