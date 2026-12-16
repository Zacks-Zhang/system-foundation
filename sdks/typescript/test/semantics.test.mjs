import assert from "node:assert/strict";
import test from "node:test";

import * as sdk from "../dist/index.js";
import {
  canonicalize,
  checkCompatibility,
  descriptorDigest,
  mapError,
  validateDescriptor,
} from "../dist/index.js";
import {
  assertContractError,
  catalog,
  deepFreeze,
  goldenFull,
  goldenPreimage,
  hex,
} from "./helpers.mjs";

const text = (value) => new TextEncoder().encode(value);

test("canonicalize rejects JavaScript values that JSON.stringify would silently coerce", () => {
  const cyclic = {};
  cyclic.self = cyclic;
  const sparse = [];
  sparse[1] = 1;
  const values = [
    undefined,
    () => 1,
    Symbol("x"),
    1n,
    Number.NaN,
    Number.POSITIVE_INFINITY,
    Number.NEGATIVE_INFINITY,
    "\ud800",
    "\udfff",
    { value: undefined },
    { value: 1n },
    { value: Number.NaN },
    [undefined],
    [() => 1],
    sparse,
    cyclic,
    new Date(0),
    new Number(1),
    new Map([["a", 1]]),
    { toJSON: () => ({ silently: "changed" }) },
  ];
  for (const value of values) assertContractError(() => canonicalize(value));
});

test("raw parser rejects invalid number grammar, aliases and non-Unicode scalar values", () => {
  const rawValues = [
    "01",
    "+1",
    ".1",
    "1.",
    "1e",
    "1e999",
    "-1e999",
    "\"\\ud800\"",
    "\"\\udc00\"",
    "{\"a\":1,\"\\u0061\":2}",
    "{\"outer\":{\"a\":1,\"\\u0061\":2}}",
  ];
  for (const raw of rawValues) assertContractError(() => canonicalize(text(raw)), "invalid_request");
  assertContractError(() => canonicalize(Buffer.from([0xed, 0xa0, 0x80])));
  assert.equal(hex(canonicalize(text("\"\\ud83d\\ude00\""))), "22f09f988022");
});

test("canonicalize handles prototype-like keys as data without changing object prototypes", () => {
  const bytes = canonicalize(text("{\"__proto__\":{\"polluted\":false},\"constructor\":1}"));
  assert.equal(
    Buffer.from(bytes).toString("utf8"),
    "{\"__proto__\":{\"polluted\":false},\"constructor\":1}",
  );
  assert.equal({}.polluted, undefined);
});

test("pure APIs accept frozen inputs and preserve the normative 308-byte golden", () => {
  const preimage = deepFreeze(goldenPreimage());
  const canonical = canonicalize(preimage);
  assert.equal(canonical.length, 308);
  assert.equal(
    descriptorDigest(preimage),
    "sha256:8f9c3bb64035388ae75df0ba9b1c8ff5a8663f4415bb709487495f35d30daeae",
  );
  const full = deepFreeze(goldenFull());
  assert.deepEqual(validateDescriptor(full, { full: true }), full);
  assert.deepEqual(validateDescriptor(canonicalize(preimage)), preimage);
  assert.deepEqual(validateDescriptor(canonicalize(full), { full: true }), full);
  assert.equal(
    descriptorDigest(canonicalize(preimage)),
    "sha256:8f9c3bb64035388ae75df0ba9b1c8ff5a8663f4415bb709487495f35d30daeae",
  );
});

test("full Descriptor enforces canonical Compact base64url without parsing payload", () => {
  const valid = goldenFull();
  valid.signatures[0] = "AA.AA.AA";
  assert.deepEqual(validateDescriptor(valid, { full: true }), valid);

  for (const signature of [
    "AB.AA.AA",
    "AA.AB.AA",
    "AA.AA.AB",
    "A.AA.AA",
    "AA=.AA.AA",
    "AA.AA",
    "AA.AA.AA.AA",
    "AA.AA.A+",
  ]) {
    const invalid = goldenFull();
    invalid.signatures[0] = signature;
    assertContractError(() => validateDescriptor(invalid, { full: true }), "invalid_request");
  }
});

test("descriptorDigest never accepts a full Descriptor as its preimage", () => {
  assertContractError(() => descriptorDigest(goldenFull()), "invalid_request");
  assertContractError(
    () => descriptorDigest(goldenPreimage(), { domain: catalog.workload_digest_domain + "x" }),
    "integrity_error",
  );
});

test("compatibility rejects non-canonical versions and invalid JavaScript numbers", () => {
  const base = {
    contract_version: "1.0",
    reader_major: 1,
    reader_minor: 1,
    min_reader_minor: 1,
    required_features: [],
    reader_features: [],
  };
  for (const field of ["reader_major", "reader_minor", "min_reader_minor"]) {
    for (const value of [true, false, 1.5, -1, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 53, 1n]) {
      assertContractError(() => checkCompatibility({ ...base, [field]: value }));
    }
  }
  for (const version of ["01.0", "1.00", "1", "1.0.0", "", 1, null]) {
    assertContractError(() => checkCompatibility({ ...base, contract_version: version }));
  }
  for (const features of [null, {}, "feature", ["valid", "valid"], [""], ["Upper"], [1]]) {
    assertContractError(() => checkCompatibility({ ...base, required_features: features }));
    assertContractError(() => checkCompatibility({ ...base, reader_features: features }));
  }
  assert.deepEqual(
    checkCompatibility({
      ...base,
      reader_major: 2,
      reader_minor: 0,
      min_reader_minor: 65535,
      required_features: ["missing"],
    }),
    { accepted: false, error_code: "invalid_request", reason: "major" },
  );
  assert.deepEqual(
    checkCompatibility({ ...base, reader_minor: 0, required_features: ["missing"] }),
    { accepted: false, error_code: "invalid_request", reason: "minor" },
  );
  assert.deepEqual(
    checkCompatibility({ ...base, required_features: ["missing"] }),
    { accepted: false, error_code: "invalid_request", reason: "feature" },
  );
});

test("mapError covers every catalog mapping and conditional retry rule", () => {
  assert.equal(catalog.problem_errors.length, 22);
  for (const mapping of catalog.problem_errors) {
    for (const idempotent of [false, true]) {
      const response = mapError({
        cause: mapping.error_code,
        request_id: "req_example",
        instance: "/v1/items/i1",
        object_level: false,
        idempotent,
      });
      const retryable = mapping.retryable === "idempotent" ? idempotent : mapping.retryable;
      assert.deepEqual(Object.keys(response).sort(), ["body", "headers"]);
      assert.deepEqual(response.body, {
        type: `urn:omni:error:foundation:${mapping.error_code}`,
        title: mapping.error_code,
        status: mapping.status,
        detail: mapping.error_code,
        instance: "/v1/items/i1",
        contract_version: "1.0",
        error_code: mapping.error_code,
        request_id: "req_example",
        retryable,
        revision: null,
        retry_after_ms: null,
        outcome_unknown: mapping.error_code === "outcome_unknown" && !idempotent,
      });
      assert.deepEqual(response.headers, {
        "Content-Type": "application/problem+json",
        "X-Request-Id": "req_example",
        "X-Contract-Version": "1.0",
      });
    }
  }
});

test("object-level Problem projections erase all existence oracles", () => {
  const causes = ["not_found", "forbidden", "cross_tenant", "approval_required", "grant_invalid"];
  const responses = causes.map((cause) => mapError({
    cause,
    request_id: "req_example",
    instance: "/v1/items/i1",
    detail: `sensitive ${cause}`,
    revision: "9",
    retry_after_ms: 1000,
    object_level: true,
    idempotent: false,
  }));
  for (const response of responses) assert.deepEqual(response, responses[0]);
  assert.equal(responses[0].body.status, 404);
  assert.equal(responses[0].body.error_code, "not_found");
  assert.equal(responses[0].body.detail, "not_found");
  assert.equal(responses[0].body.revision, null);
  assert.equal(responses[0].body.retry_after_ms, null);
  assert.equal(responses[0].body.outcome_unknown, false);
});

test("Problem inputs enforce retry and safe field boundaries", () => {
  const base = {
    cause: "rate_limited",
    request_id: "req_example",
    instance: "/v1/items/i1",
    object_level: false,
    idempotent: false,
  };
  assert.equal(mapError({ ...base, retry_after_ms: 2147483647 }).body.retry_after_ms, 2147483647);
  for (const value of [-1, 2147483648, 1.5, Number.NaN, true, "1"]) {
    assertContractError(() => mapError({ ...base, retry_after_ms: value }));
  }
  assertContractError(() => mapError({ ...base, cause: "cursor_stale", retry_after_ms: 0 }));
  assertContractError(() => mapError({ ...base, cause: "unavailable", retry_after_ms: 0 }));
  assert.equal(
    mapError({ ...base, cause: "unavailable", idempotent: true, retry_after_ms: 0 }).body.retryable,
    true,
  );
  assertContractError(() => mapError({ ...base, cause: "unknown_internal_cause" }));
  for (const instance of ["", false, 0, "/v1/items?token=secret", "/v1/items#fragment", "relative", "urn:x\nforbidden"]) {
    assertContractError(() => mapError({ ...base, instance }));
  }
  for (const requestId of ["Upper", "req_example\n", "", "a".repeat(129), 1, null]) {
    assertContractError(() => mapError({ ...base, request_id: requestId }));
  }
  assertContractError(() => mapError({ ...base, revision: 1 }));
  assertContractError(() => mapError({ ...base, object_level: "yes" }));
  assertContractError(() => mapError({ ...base, idempotent: "yes" }));
  for (const cause of ["unavailable", "internal"]) {
    const defaults = mapError({ cause, request_id: "req_example" });
    assert.equal(defaults.body.retryable, false);
    assert.equal(defaults.body.instance, `urn:omni:request:${cause}`);
  }
});

test("Problem instance null and undefined select safe defaults", () => {
  for (const instance of [null, undefined]) {
    const ordinary = mapError({ cause: "unavailable", request_id: "req_example", instance });
    assert.equal(ordinary.body.instance, "urn:omni:request:unavailable");
    const objectLevel = mapError({
      cause: "forbidden",
      request_id: "req_example",
      instance,
      object_level: true,
    });
    assert.equal(objectLevel.body.instance, "urn:omni:request:not_found");
  }
});

test("production exports include Descriptor JWS without authorization or production trust bootstrap", () => {
  assert.equal(typeof sdk.signWorkloadRegistrationDescriptor, "function");
  assert.equal(typeof sdk.verifyWorkloadRegistrationDescriptor, "function");
  const forbidden = /grant|permit|lifecycle|bootstrap|keyprovider|trustbundle|testonly|\bpep\b/i;
  // S06 ships validation/projection entries for the frozen BootstrapTrustPin and
  // TrustBundle contract objects (no KMS, no real bootstrap); only these exact
  // names are exempt, every other bootstrap/trustbundle-like export stays rejected.
  const s06ContractValidationEntries = new Set(["bootstrapRequestDigest", "validateBootstrapPin", "validateTrustBundle"]);
  for (const name of s06ContractValidationEntries) assert.equal(typeof sdk[name], "function");
  for (const name of Object.keys(sdk)) {
    if (s06ContractValidationEntries.has(name)) continue;
    assert.doesNotMatch(name, forbidden);
  }
});
