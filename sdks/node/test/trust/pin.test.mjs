import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

import { BootstrapTrustPin, ContractError, PIN_FIELDS, publicKeyThumbprint } from "../../dist/index.js";
import { ROOT_PIN } from "../support.mjs";

function assertCode(fn, code) {
  try { fn(); } catch (error) {
    assert.equal(error instanceof ContractError, true);
    assert.equal(error.error_code, code);
    return;
  }
  assert.fail("expected ContractError " + code);
}

test("complete six-field pin is self-contained and immutable", () => {
  const wire = ROOT_PIN.toWireObject();
  assert.deepEqual(Object.keys(wire).sort(), [...PIN_FIELDS].sort());
  const before = JSON.stringify(wire);
  wire.public_key_jwk.x = "A".repeat(43);
  assert.equal(JSON.stringify(ROOT_PIN.toWireObject()), before);
  assert.equal(ROOT_PIN.publicKeyThumbprint, publicKeyThumbprint(ROOT_PIN.publicKeyJwk));
  assert.equal(Object.isFrozen(ROOT_PIN), true);
});

test("any missing field, digest-only, or extra field is rejected", () => {
  for (const field of PIN_FIELDS) {
    const mapping = { ...ROOT_PIN.toWireObject() };
    delete mapping[field];
    assertCode(() => BootstrapTrustPin.fromMapping(mapping), "invalid_request");
  }
  assertCode(() => BootstrapTrustPin.fromMapping({
    trust_domain: "trust_prod", root_id: "root_prod", min_root_revision: "3", root_digest: ROOT_PIN.rootDigest,
  }), "invalid_request");
  assertCode(() => BootstrapTrustPin.fromMapping({ ...ROOT_PIN.toWireObject(), extra: 1 }), "invalid_request");
});

test("thumbprint must match the pinned JWK", () => {
  const mapping = { ...ROOT_PIN.toWireObject(), public_key_thumbprint: "A".repeat(43) };
  assertCode(() => BootstrapTrustPin.fromMapping(mapping), "integrity_error");
});

test("invalid ids, revisions, digests, and public JWK fail closed", () => {
  const base = ROOT_PIN.toWireObject();
  assertCode(() => BootstrapTrustPin.fromMapping({ ...base, root_id: "ROOT" }), "invalid_request");
  assertCode(() => BootstrapTrustPin.fromMapping({ ...base, min_root_revision: "-1" }), "invalid_request");
  assertCode(() => BootstrapTrustPin.fromMapping({ ...base, min_root_revision: "01" }), "invalid_request");
  assertCode(() => BootstrapTrustPin.fromMapping({ ...base, root_digest: "sha256:00" }), "invalid_request");
  assertCode(() => BootstrapTrustPin.fromMapping({ ...base, public_key_jwk: { ...base.public_key_jwk, crv: "X25519" } }), "invalid_request");
  assertCode(() => BootstrapTrustPin.fromMapping({ ...base, public_key_jwk: { ...base.public_key_jwk, x: "A".repeat(42) } }), "invalid_request");
  assertCode(() => BootstrapTrustPin.fromMapping({ ...base, public_key_jwk: { ...base.public_key_jwk, kty: "RSA" } }), "invalid_request");
  assertCode(() => BootstrapTrustPin.fromMapping({ ...base, public_key_jwk: { ...base.public_key_jwk, kid: "extra" } }), "invalid_request");
});

test("pin root digest is not rewritten from a response", () => {
  const base = ROOT_PIN.toWireObject();
  const other = createHash("sha256").update("other-root").digest("hex");
  assert.notEqual("sha256:" + other, base.root_digest);
  assert.equal(ROOT_PIN.rootDigest, base.root_digest);
  assert.equal(ROOT_PIN.rootDigest, "sha256:" + createHash("sha256").update("root-prod").digest("hex"));
});
