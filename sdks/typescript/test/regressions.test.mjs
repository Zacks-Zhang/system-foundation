import assert from "node:assert/strict";
import test from "node:test";

import {
  canonicalize,
  checkCompatibility,
  descriptorDigest,
  validateDescriptor,
} from "../dist/index.js";
import {
  assertContractError,
  goldenFull,
  goldenPreimage,
} from "./helpers.mjs";

const goldenDigest = "sha256:8f9c3bb64035388ae75df0ba9b1c8ff5a8663f4415bb709487495f35d30daeae";

test("own non-enumerable toJSON functions and getters never execute", () => {
  for (const value of [{ a: 1 }, [1]]) {
    let calls = 0;
    Object.defineProperty(value, "toJSON", {
      configurable: true,
      enumerable: false,
      value: () => {
        calls += 1;
        return { silently: "changed" };
      },
    });
    assertContractError(() => canonicalize(value));
    assert.equal(calls, 0);
  }

  const accessor = { a: 1 };
  let getterCalls = 0;
  let functionCalls = 0;
  Object.defineProperty(accessor, "toJSON", {
    configurable: true,
    enumerable: false,
    get: () => {
      getterCalls += 1;
      return () => {
        functionCalls += 1;
        return { silently: "changed" };
      };
    },
  });
  assertContractError(() => canonicalize(accessor));
  assert.equal(getterCalls, 0);
  assert.equal(functionCalls, 0);

  const preimage = goldenPreimage();
  let digestCalls = 0;
  Object.defineProperty(preimage, "toJSON", {
    configurable: true,
    enumerable: false,
    value: () => {
      digestCalls += 1;
      return { ...goldenPreimage(), workload_id: "wl_attacker" };
    },
  });
  assertContractError(() => descriptorDigest(preimage));
  assert.equal(digestCalls, 0);
  delete preimage.toJSON;
  assert.equal(descriptorDigest(preimage), goldenDigest);
});

test("Object.prototype toJSON pollution is rejected and always restored", () => {
  const original = Object.getOwnPropertyDescriptor(Object.prototype, "toJSON");
  let calls = 0;
  let getterCalls = 0;
  const replacement = () => {
    calls += 1;
    return { silently: "changed" };
  };
  try {
    Object.defineProperty(Object.prototype, "toJSON", {
      configurable: true,
      enumerable: false,
      writable: true,
      value: replacement,
    });
    assertContractError(() => canonicalize({ a: 1 }));
    assertContractError(() => canonicalize([1]));
    assertContractError(() => canonicalize(new TextEncoder().encode('{"raw":true}')));
    assertContractError(() => descriptorDigest(goldenPreimage()));
    assert.equal(calls, 0);

    Object.defineProperty(Object.prototype, "toJSON", {
      configurable: true,
      enumerable: false,
      get: () => {
        getterCalls += 1;
        return replacement;
      },
    });
    assertContractError(() => canonicalize({ a: 1 }));
    assertContractError(() => canonicalize(new TextEncoder().encode('{"raw":true}')));
    assert.equal(getterCalls, 0);
    assert.equal(calls, 0);
  } finally {
    if (original === undefined) delete Object.prototype.toJSON;
    else Object.defineProperty(Object.prototype, "toJSON", original);
  }
  assert.equal(Object.hasOwn(Object.prototype, "toJSON"), original !== undefined);
  assert.equal(descriptorDigest(goldenPreimage()), goldenDigest);
});

test("Descriptor validation requires every closed field as an own property", () => {
  assertContractError(() => validateDescriptor(Object.create(goldenPreimage())));
  assertContractError(() => validateDescriptor(Object.create(goldenFull()), { full: true }));

  for (const full of [false, true]) {
    const value = full ? goldenFull() : goldenPreimage();
    const thumbprint = value.workload_key_thumbprint;
    delete value.workload_key_thumbprint;
    Object.setPrototypeOf(value, { workload_key_thumbprint: thumbprint });
    assertContractError(() => validateDescriptor(value, { full }));
    if (!full) assertContractError(() => descriptorDigest(value));
  }
});

test("compatibility rejects sparse feature arrays", () => {
  const input = {
    contract_version: "1.0",
    reader_major: 1,
    reader_minor: 0,
    min_reader_minor: 0,
    required_features: [],
    reader_features: [],
  };
  assertContractError(() => checkCompatibility({ ...input, required_features: new Array(1) }));
  assertContractError(() => checkCompatibility({ ...input, reader_features: new Array(1) }));
});
