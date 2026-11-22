import assert from "node:assert/strict";
import { createHash } from "node:crypto";

import {
  canonicalize,
  checkCompatibility,
  descriptorDigest,
  mapError,
  registrationFactsDigest,
  signWorkloadRegistrationDescriptor,
  validateDescriptor,
  validateRegistrationFacts,
  verifyWorkloadRegistrationDescriptor,
} from "../dist/index.js";
import { parseTestTime, TestOnlyTrustView } from "../dist/test-only-trust.js";
import {
  assertContractError,
  catalog,
  hex,
  inputValue,
  preimageOf,
  vectorById,
} from "./helpers.mjs";

export function runVector(vector) {
  const expected = vector.expected;
  const input = inputValue(vector);

  if (vector.operation === "jcs") {
    if (!expected.accepted) {
      assertContractError(() => canonicalize(input), expected.error_code);
      return;
    }
    assert.equal(hex(canonicalize(input)), expected.canonical_hex);
    return;
  }

  if (vector.operation === "descriptor") {
    const options = { full: vector.form === "full" };
    if (!expected.accepted) {
      assertContractError(() => validateDescriptor(input, options), expected.error_code);
      return;
    }
    const validated = validateDescriptor(input, options);
    const preimage = preimageOf(validated);
    if (Object.hasOwn(expected, "canonical_hex")) {
      assert.equal(hex(canonicalize(preimage)), expected.canonical_hex);
    }
    if (Object.hasOwn(expected, "digest")) {
      assert.equal(descriptorDigest(preimage), expected.digest);
    }
    return;
  }

  if (vector.operation === "digest") {
    if (!expected.accepted) {
      assertContractError(
        () => descriptorDigest(input, { domain: vector.domain }),
        expected.error_code,
      );
      return;
    }
    const actual = descriptorDigest(input, { domain: vector.domain });
    if (Object.hasOwn(expected, "digest")) assert.equal(actual, expected.digest);
    if (Object.hasOwn(expected, "digest_not_equal")) assert.notEqual(actual, expected.digest_not_equal);
    if (Object.hasOwn(expected, "canonical_hex")) {
      assert.equal(hex(canonicalize(input)), expected.canonical_hex);
    }
    return;
  }

  if (vector.operation === "digest_without_separator") {
    const canonical = canonicalize(input);
    const withoutNul = createHash("sha256")
      .update(Buffer.from(catalog.workload_digest_domain, "utf8"))
      .update(canonical)
      .digest("hex");
    assert.notEqual(`sha256:${withoutNul}`, expected.digest_not_equal);
    assert.equal(descriptorDigest(input), expected.digest_not_equal);
    return;
  }

  if (vector.operation === "compatibility") {
    if (!expected.accepted && !Object.hasOwn(expected, "reason")) {
      assertContractError(() => checkCompatibility({ ...vector.input }), expected.error_code);
      return;
    }
    const result = checkCompatibility({ ...vector.input });
    assert.equal(result.accepted, expected.accepted);
    assert.equal(result.error_code, expected.error_code);
    assert.equal(result.reason, expected.reason ?? null);
    return;
  }

  if (vector.operation === "problem") {
    if (!expected.accepted) {
      assertContractError(() => mapError({ ...vector.input }), expected.error_code);
      return;
    }
    const response = mapError({ ...vector.input });
    assert.equal(response.body.status, expected.status);
    if (Object.hasOwn(expected, "equivalent_to")) {
      assert.deepEqual(response, mapError({ ...vectorById.get(expected.equivalent_to).input }));
    }
    return;
  }

  if (
    vector.operation === "registration_facts_read" ||
    vector.operation === "registration_facts_execute"
  ) {
    const run = () => validateRegistrationFacts(input, {
      expectedManifestDigest: vector.input.expected_manifest_digest,
      expectedWorkloadId: vector.input.expected_workload_id,
      registrationFactsDigest: vector.input.registration_facts_digest,
      executable: vector.operation === "registration_facts_execute",
    });
    if (!expected.accepted) {
      assertContractError(run, expected.error_code);
      return;
    }
    const facts = run();
    assert.equal(hex(canonicalize(facts)), expected.canonical_hex);
    assert.equal(registrationFactsDigest(facts), expected.digest);
    return;
  }

  if (vector.operation === "workload_jws_sign") {
    const run = () => signWorkloadRegistrationDescriptor(input, {
      privateKeyJwk: vector.input.test_only_private_jwk,
      kid: vector.input.kid,
      typ: vector.input.typ,
    });
    if (!expected.accepted) {
      assertContractError(run, expected.error_code);
      return;
    }
    const descriptor = run();
    const preimage = preimageOf(descriptor);
    assert.equal(hex(canonicalize(preimage)), expected.canonical_hex);
    assert.equal(descriptor.descriptor_digest, expected.digest);
    assert.deepEqual(descriptor.signatures, expected.jws);
    return;
  }

  if (vector.operation === "workload_jws_verify") {
    const run = () => verifyWorkloadRegistrationDescriptor(input, {
      trustView: new TestOnlyTrustView(vector.input.test_only_trust),
      issuer: vector.input.issuer,
      effectiveNow: parseTestTime(vector.input.effective_now),
    });
    if (!expected.accepted) {
      assertContractError(run, expected.error_code);
      return;
    }
    const result = run();
    assert.equal(hex(result.payload), expected.canonical_hex);
    assert.equal(result.descriptorDigest, expected.digest);
    assert.deepEqual(result.descriptor.signatures, expected.jws);
    assert.deepEqual(result.verifiedKids, expected.verified_kids);
    return;
  }

  assert.fail(`untested vector operation ${vector.operation}`);
}
