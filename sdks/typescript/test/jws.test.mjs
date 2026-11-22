import assert from "node:assert/strict";
import test from "node:test";

import { ed25519 } from "@noble/curves/ed25519.js";

import {
  signWorkloadRegistrationDescriptor,
  validateDescriptor,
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

test("signing rejects a mismatched private and public JWK before signing", () => {
  const vector = vectorById.get("workload.jws.reject.signing.private-jwk-public-mismatch");
  const options = {
    privateKeyJwk: vector.input.test_only_private_jwk,
    kid: vector.input.kid,
    get typ() {
      assert.fail("later signing options were read with mismatched JWK members");
    },
  };
  assertContractError(
    () => signWorkloadRegistrationDescriptor(vector.input.value, options),
    vector.expected.error_code,
  );
});

test("signing enforces the Compact JWS output boundary", () => {
  const { input } = vectorById.get("workload.jws.golden.sign-one");
  const value = { ...input.value, workload_id: "wl_examplex" };
  const signWithTypLength = (length) => signWorkloadRegistrationDescriptor(value, {
    privateKeyJwk: input.test_only_private_jwk,
    kid: input.kid,
    typ: "a".repeat(length),
  });
  const descriptor = signWithTypLength(11766);
  assert.equal(descriptor.descriptor_digest, "sha256:5c55405a502bceddff7f23c06a2af327b97f3f7be00e2cdc43e6653345029263");
  assert.equal(descriptor.signatures[0].length, 16384);
  validateDescriptor(descriptor, { full: true });
  assertContractError(() => signWithTypLength(11767));
});

test("Compact and kid grammars reject trailing line terminators", () => {
  const vector = vectorById.get("workload.jws.golden.verify-one");
  const value = structuredClone(vector.input.value);
  value.signatures[0] += "\n";
  const trust = new TrustSpy(vector.input.test_only_trust);
  assertContractError(() => verify(vector, trust, value));
  assert.deepEqual(trust.kids, []);
});
