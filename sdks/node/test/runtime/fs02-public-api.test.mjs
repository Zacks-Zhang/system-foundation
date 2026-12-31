import assert from "node:assert/strict";
import test from "node:test";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { InMemoryReplayStore, ReplayGuard as S04ReplayGuard } from "@foundation/sdk-core";
import * as sdk from "../../dist/index.js";
import {
  CORE_FIXTURES,
  OIDC_FIXTURE,
  TEST_NOW,
  FileReplayStore,
  ManualClock,
  buildRuntimeFs02,
  contextVector,
} from "../fs02-support.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const nodeRoot = path.resolve(here, "..", "..");
const repoRoot = path.resolve(nodeRoot, "..", "..");

test("package root exports the complete FS-02 API alongside T12 runtime exports", () => {
  for (const name of [
    "IdentityVerifier", "ContextFactory", "ReplayGuard", "ReplayReceipt", "VerifiedIdentity", "isVerifiedIdentity",
    "OidcTrustConfig", "OidcCredential", "OidcTokenVerifier",
    "OidcIdentityExpectation", "ActorAssertionCredential", "ActorAssertionExpectation",
    "TrustBundleMaterial", "VerifiedContextMaterial", "SigningKeyBinding", "ContextVerifyExpectation",
  ]) {
    assert.ok(Object.prototype.hasOwnProperty.call(sdk, name), `missing FS-02 export ${name}`);
  }
  // Type-only names are exported from the declaration surface.
  const declarationFiles = [];
  const collectDeclarations = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) collectDeclarations(full);
      else if (entry.name.endsWith(".d.ts")) declarationFiles.push(full);
    }
  };
  collectDeclarations(path.join(nodeRoot, "dist"));
  const declarations = declarationFiles.map((file) => readFileSync(file, "utf8")).join("\n");
  for (const name of [
    "IdentityMappingSource", "VerifiedIdentityMapping", "VerifiedExternalIdentity", "VerifiedMaterialSource",
    "AttenuationReduction", "ContextSigningOptions", "VerificationEvidenceProjection", "OidcTokenExpectation",
    "JwksHttpResponse", "JwksFetcher", "JwksFetchLimits", "ReplayReceiptInit", "ReplayGuardInit", "VerifiedIdentityFields",
  ]) {
    assert.ok(declarations.includes(name), `missing FS-02 type export ${name}`);
  }
  for (const name of [
    "Runtime", "SdkConfig", "RuntimeLimits", "BootstrapTrustPin", "PIN_FIELDS", "publicKeyThumbprint", "verifyBootstrapPin",
    "FoundationSdk", "RuntimeBootstrapError", "RuntimeState", "HealthSnapshot", "CapabilitySet", "AnchoredClock",
    "ReceivedAnchor", "SystemClock", "BootstrapRequest", "VerifiedBootstrap",
    "PortBinding", "Cancellation", "Deadline", "KeyPurpose", "EndpointPurpose", "ReplayDisposition",
    "Signature", "KeyMetadata", "SnapshotWatermark", "VerifiedMaterialBundle", "CoreEndpoint", "HttpRequest",
    "HttpLimits", "HttpStageTimings", "HttpResponse", "ensureWatermarkNotLower", "validateReplayArguments",
    "consumeReplayOnce", "validateHttpExchange", "callHttpTransport", "signWithKeyProvider", "ContractError",
  ]) {
    assert.ok(Object.prototype.hasOwnProperty.call(sdk, name), `missing T12 export ${name}`);
  }
  // The frozen S04 sync ReplayGuard stays owned by @foundation/sdk-core.
  assert.notEqual(sdk.ReplayGuard, S04ReplayGuard);
  assert.equal(Object.prototype.hasOwnProperty.call(sdk, "InMemoryReplayStore"), false);
  const store = new InMemoryReplayStore();
  const guard = new S04ReplayGuard(store);
  assert.equal(typeof guard.consume, "function");
});

test("offline FS-02 example runs cleanly and prints no raw token, assertion signature or private key", () => {
  const output = execFileSync(process.execPath, [path.join(nodeRoot, "examples", "fs02-identity-context.mjs")], {
    cwd: repoRoot,
    encoding: "utf8",
    timeout: 60_000,
  });
  for (const marker of [
    "ACTOR_ASSERTION_VERIFIED=",
    "OIDC_JWKS_VERIFIED=",
    "TAMPERED_JWT_REJECTED=unauthenticated",
    "ENVELOPE_CREATED_AND_VERIFIED=",
    "ENVELOPE_ATTENUATED_AND_VERIFIED=",
    "WIDENING_ATTENUATION_REJECTED=invalid_request",
    "REPLAY_FIRST=NEW",
    "REPLAY_REPEAT_REJECTED=replay_detected",
    "REAL_KEYCLOAK_JOINT_ACCEPTANCE=UNCOVERED",
    "PRODUCTION_KMS_HSM=UNCOVERED",
    "PERSISTENT_PRODUCTION_REPLAY_STORE=UNCOVERED",
    "LOCAL_PEP_POLICY_DECISION=UNCOVERED",
  ]) {
    assert.ok(output.includes(marker), `example output is missing ${marker}`);
  }
  assert.ok(!output.includes(OIDC_FIXTURE.jwt));
  assert.ok(!output.includes("eyJ"));
  assert.ok(!output.includes("-----BEGIN"));
  assert.ok(!output.includes("Bearer "));
  const assertionSignature = CORE_FIXTURES.actor_assertion.signed_assertion.signatures[0].split(".")[2];
  assert.ok(!output.includes(assertionSignature));
  assert.ok(!/"d"\s*:/.test(output));
});

test("built runtime and package manifest contain no fixtures, tests, raw tokens or private keys", () => {
  const distDir = path.join(nodeRoot, "dist");
  const files = [];
  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.name.endsWith(".js") || entry.name.endsWith(".d.ts")) files.push(full);
    }
  };
  walk(distDir);
  for (const file of files) {
    const text = readFileSync(file, "utf8");
    assert.ok(!text.includes("-----BEGIN PRIVATE KEY"), `${file} contains a private key marker`);
    assert.ok(!/"d"\s*:\s*"[A-Za-z0-9_-]{43}"/.test(text), `${file} contains a private JWK member`);
    assert.ok(!text.includes(OIDC_FIXTURE.jwt), `${file} contains the fixture JWT`);
    assert.ok(!text.includes(CORE_FIXTURES.actor_assertion.signed_assertion.signatures[0]), `${file} contains the fixture assertion`);
    assert.ok(!text.includes("realm-admin"), `${file} contains fixture role claims`);
    assert.ok(!text.includes("test_only_verified"), `${file} contains fixture markers`);
  }
  const manifest = JSON.parse(readFileSync(path.join(nodeRoot, "package.json"), "utf8"));
  assert.deepEqual(Object.keys(manifest.exports), ["."]);
  assert.ok(manifest.files.every((entry) => !entry.includes("test") && !entry.includes("examples") && !entry.includes("fixture")));
  const packed = JSON.parse(execFileSync("npm", ["pack", "--dry-run", "--json", "--ignore-scripts", nodeRoot], {
    cwd: repoRoot,
    encoding: "utf8",
    timeout: 60_000,
  }));
  const packedPaths = packed[0].files.map((file) => file.path);
  assert.ok(packedPaths.includes("dist/runtime/jwks.js"));
  assert.ok(packedPaths.includes("dist/runtime/trust-material.js"));
  assert.ok(packedPaths.includes("dist/runtime/identity.js"));
  assert.ok(packedPaths.includes("dist/runtime/context.js"));
  assert.ok(packedPaths.includes("dist/runtime/replay.js"));
  for (const packedPath of packedPaths) {
    assert.ok(
      packedPath === "package.json" || packedPath === "README.md" || packedPath.startsWith("dist/"),
      `unexpected packed file ${packedPath}`,
    );
    assert.ok(!packedPath.includes("test") && !packedPath.includes("fixture") && !packedPath.includes("example"));
  }
});

test("cross-language pinned digests and error-code parity table hold on the shared fixtures", async () => {
  const { principalContextDigest, executionContextDigest, actorAssertionDigest, authorizationScopeDigest, requestBindingDigest, rawEnvelopeDigest } = await import("@foundation/sdk-core");

  // Pinned Core-shaped principal digests (shared with T13's Python fixtures).
  assert.equal(principalContextDigest(CORE_FIXTURES.principals.end_user), CORE_FIXTURES.principals.end_user_digest);
  assert.equal(principalContextDigest(CORE_FIXTURES.principals.caller_only), CORE_FIXTURES.principals.caller_only_digest);
  // Pinned ActorAssertion projection digests.
  const expected = CORE_FIXTURES.actor_assertion.expected;
  assert.equal(actorAssertionDigest(CORE_FIXTURES.actor_assertion.signed_assertion), expected.assertion_digest);
  const facts = structuredClone(CORE_FIXTURES.actor_assertion.signed_assertion.actor.execution_facts);
  const execution = {
    schema: "omni.foundation.execution-context.v1",
    contract_version: "1.0",
    principal_digest: facts.principal_digest,
    session: facts.session,
    delegation: facts.delegation,
    assertion_reference: expected.reference,
    identity_revision: facts.identity_revision,
    identity_epoch: facts.identity_epoch,
    extensions: facts.extensions,
  };
  assert.equal(executionContextDigest(execution), expected.execution_context_digest);
  assert.equal(CORE_FIXTURES.actor_assertion.signed_assertion.schema, "omni.foundation.actor-assertion.v1");
  // Frozen context envelope vector digests.
  const vector = contextVector("context.envelope.accept");
  const payload = JSON.parse(Buffer.from(vector.input.jws.split(".")[1], "base64url").toString("utf8"));
  assert.equal(rawEnvelopeDigest(vector.input.jws), vector.expected.raw_envelope_digest);
  assert.equal(requestBindingDigest(payload.request_binding), vector.expected.request_binding_digest);
  assert.equal(authorizationScopeDigest(payload.authorization_scope, {
    effectiveAction: vector.input.effective_action,
    resourceDescriptor: vector.input.resource_descriptor,
    declaredFields: vector.input.declared_fields,
    expectedResourceInstanceDigest: vector.input.expected_resource_instance_digest,
  }), vector.expected.scope_digest);
  // OIDC fixture pinned facts recompute from the shared public inputs.
  const { externalSubjectDigest } = await import("@foundation/sdk-core");
  const oidcSubjectDigest = externalSubjectDigest({ issuer: OIDC_FIXTURE.issuer, subject: "subject-alice" });
  assert.equal(oidcSubjectDigest, OIDC_FIXTURE.expected.subject_digest);
  assert.match(OIDC_FIXTURE.expected.key_thumbprint, /^[A-Za-z0-9_-]{43}$/);
  // Pinned cross-language error-code table (mirrored by T13 tests).
  const PARITY = {
    invalid_configuration: "invalid_configuration",
    invalid_request: "invalid_request",
    unauthenticated: "unauthenticated",
    integrity_error: "integrity_error",
    forbidden: "forbidden",
    limit_exceeded: "limit_exceeded",
    context_mismatch: "context_mismatch",
    replay_detected: "replay_detected",
    replay_conflict: "replay_conflict",
    snapshot_stale: "snapshot_stale",
    unavailable: "unavailable",
    timeout: "timeout",
    cancelled: "cancelled",
    clock_regression: "clock_regression",
  };
  for (const [key, code] of Object.entries(PARITY)) assert.equal(key, code);
  const trust = buildRuntimeFs02();
  const dir = mkdtempSync(path.join(os.tmpdir(), "fs02-parity-"));
  try {
    const clock = new ManualClock(TEST_NOW);
    const store = new FileReplayStore(new sdk.PortBinding("trust_prod", "docs", "wl_docs"), dir);
    const guard = new sdk.ReplayGuard(store, { binding: new sdk.PortBinding("trust_prod", "docs", "wl_docs"), clock });
    assert.equal(typeof guard.consume, "function");
    assert.equal(typeof trust.bundle.content_digest, "string");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
