import assert from "node:assert/strict";
import test from "node:test";

import { ed25519 } from "@noble/curves/ed25519.js";

import {
  signWorkloadRegistrationDescriptor,
  verifyWorkloadRegistrationDescriptor,
} from "../dist/index.js";
import { parseTestTime, TestOnlyTrustView } from "../dist/test-only-trust.js";
import { assertContractError, vectorById, vectors } from "./helpers.mjs";

class TrustSpy {
  constructor(value) {
    this.delegate = new TestOnlyTrustView(value);
    this.kids = [];
  }

  getWorkloadRegistrationKey(kid, context) {
    this.kids.push(kid);
    return this.delegate.getWorkloadRegistrationKey(kid, context);
  }
}

function verify(vector, trustView = new TestOnlyTrustView(vector.input.test_only_trust), value = vector.input.value) {
  return verifyWorkloadRegistrationDescriptor(value, {
    trustView,
    issuer: vector.input.issuer,
    effectiveNow: parseTestTime(vector.input.effective_now),
  });
}

test("locked Ed25519 dependency matches the independent RFC 8037 known answer", () => {
  const vector = vectorById.get("workload.jws.golden.sign-one");
  const secret = Buffer.from(vector.input.test_only_private_jwk.d, "base64url");
  const publicKey = Buffer.from(vector.input.test_only_private_jwk.x, "base64url");
  const message = new TextEncoder().encode(
    "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc",
  );
  const expected = Buffer.from(
    "hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg",
    "base64url",
  );
  assert.ok(Buffer.from(ed25519.sign(message, secret)).equals(expected));
  assert.equal(ed25519.verify(expected, message, publicKey, { zip215: false }), true);
});

test("every header and Compact failure occurs before local trust lookup", () => {
  const selected = vectors.filter((vector) => vector.vector_id.startsWith(
    "workload.jws.reject.header.",
  ) || vector.vector_id.startsWith("workload.jws.reject.compact."));
  assert.equal(selected.length, 26);
  for (const vector of selected) {
    const trust = new TrustSpy(vector.input.test_only_trust);
    assertContractError(() => verify(vector, trust), vector.expected.error_code);
    assert.deepEqual(trust.kids, [], vector.vector_id);
  }
});

test("trust and signature failures occur before Descriptor business getters", () => {
  for (const vectorId of [
    "workload.jws.reject.trust.unknown-kid",
    "workload.jws.reject.signature.invalid",
    "workload.jws.reject.signature.payload-tampered",
    "workload.jws.reject.signature.seven-valid-one-invalid",
  ]) {
    const vector = vectorById.get(vectorId);
    const value = structuredClone(vector.input.value);
    const trust = new TrustSpy(vector.input.test_only_trust);
    Object.defineProperty(value, "workload_id", {
      enumerable: true,
      get() {
        throw new Error("Descriptor business binding was reached too early");
      },
    });
    assertContractError(() => verify(vector, trust, value), vector.expected.error_code);
    if (vectorId === "workload.jws.reject.signature.seven-valid-one-invalid") {
      assert.deepEqual(trust.kids, Array.from(
        { length: 8 },
        (_, index) => `foundation-registration-test-${index + 1}`,
      ));
    }
  }
});

test("Foundation signing kid is never confused with the workload key thumbprint", () => {
  const vector = vectorById.get("workload.jws.golden.verify-one");
  const trust = new TrustSpy(vector.input.test_only_trust);
  const result = verify(vector, trust);
  assert.deepEqual(trust.kids, ["foundation-registration-test-1"]);
  assert.notEqual(trust.kids[0], result.descriptor.workload_key_thumbprint);
});

test("all valid signatures must cover identical payload bytes", () => {
  const vector = vectorById.get("workload.jws.golden.sign-one");
  const { test_only_private_jwk: privateKeyJwk, value: preimage } = vector.input;
  const first = signWorkloadRegistrationDescriptor(preimage, {
    privateKeyJwk,
    kid: "foundation-registration-test-1",
    typ: "application/jose",
  });
  const second = signWorkloadRegistrationDescriptor({ ...preimage, registration_revision: "2" }, {
    privateKeyJwk,
    kid: "foundation-registration-test-2",
    typ: "application/jose",
  });
  const publicKeyJwk = {
    kty: privateKeyJwk.kty,
    crv: privateKeyJwk.crv,
    x: privateKeyJwk.x,
  };
  const trustView = { getWorkloadRegistrationKey: () => publicKeyJwk };
  assertContractError(() => verifyWorkloadRegistrationDescriptor({
    ...first,
    signatures: [first.signatures[0], second.signatures[0]],
  }, {
    trustView,
    issuer: "https://test-only.foundation.invalid/",
    effectiveNow: parseTestTime("2026-01-01T00:00:00.000Z"),
  }), "invalid_request");
});

test("signing rejects a mismatched private and public JWK member", () => {
  const vector = vectorById.get("workload.jws.golden.sign-one");
  const privateKeyJwk = {
    ...vector.input.test_only_private_jwk,
    x: "dfwkiZUoPtvScvY6b8pWmewTFmnmdx15Qc9qpQ3-awc",
  };
  assertContractError(() => signWorkloadRegistrationDescriptor(vector.input.value, {
    privateKeyJwk,
    kid: vector.input.kid,
    typ: vector.input.typ,
  }));
});

test("Compact and kid grammars reject trailing line terminators", () => {
  const vector = vectorById.get("workload.jws.golden.verify-one");
  const value = structuredClone(vector.input.value);
  value.signatures[0] += "\n";
  const trust = new TrustSpy(vector.input.test_only_trust);
  assertContractError(() => verify(vector, trust, value));
  assert.deepEqual(trust.kids, []);
});
