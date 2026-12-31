import assert from "node:assert/strict";
import test from "node:test";
import { sign as cryptoSign } from "node:crypto";

import { canonicalize } from "@foundation/sdk-core";
import {
  ActorAssertionCredential,
  ActorAssertionExpectation,
  Cancellation,
  ContractError,
  Deadline,
  IdentityVerifier,
  OidcCredential,
  OidcIdentityExpectation,
  OidcTrustConfig,
  TrustBundleMaterial,
  VerifiedIdentity,
  isVerifiedIdentity,
} from "../../dist/index.js";
import {
  ACTOR_AUDIENCE,
  ACTOR_ISSUER,
  CORE_FIXTURES,
  OIDC_FIXTURE,
  TEST_NOW,
  WORKLOAD_AUDIENCE,
  StaticJwksFetcher,
  StaticMappingSource,
  b64url,
  buildRuntimeFs02,
  buildTrustBundle,
  defaultActorAssertionBody,
  ed25519Key,
  expectContractError,
  expectContractErrorAsync,
  issuerTrustDescriptor,
  keyDescriptor,
  mappingFromPrincipal,
  signAssertionWith,
} from "../fs02-support.mjs";

function options() {
  return { deadline: new Deadline(10_000_000_000n + 60_000_000_000n), cancellation: new Cancellation() };
}

function actorExpectation(trust, overrides = {}) {
  const material = new TrustBundleMaterial(trust.bundle, { effectiveNow: TEST_NOW });
  return new ActorAssertionExpectation({
    expectedIssuer: ACTOR_ISSUER,
    expectedAudiences: [ACTOR_AUDIENCE],
    effectiveNow: TEST_NOW,
    trustMaterial: material,
    ...overrides,
  });
}

function verifyAssertion(trust, body, { actorKey = trust.actorKey, kid = actorKey.kid, expectationOverrides = {} } = {}) {
  const assertion = signAssertionWith({ ...actorKey, kid }, body);
  const verifier = new IdentityVerifier({});
  return { assertion, verifier, expectation: actorExpectation(trust, expectationOverrides) };
}

function jwsEd25519(privateKey, header, payloadBytes) {
  const headerSegment = b64url(canonicalize(header));
  const payloadSegment = b64url(payloadBytes);
  const signature = cryptoSign(null, Buffer.from(`${headerSegment}.${payloadSegment}`, "ascii"), privateKey);
  return `${headerSegment}.${payloadSegment}.${b64url(signature)}`;
}

function expectCode(action, code) {
  return expectContractError(action, code);
}

async function expectCodeAsync(action, code) {
  return expectContractErrorAsync(action, code);
}

test("fixture ActorAssertion verifies into a provenance-sealed VerifiedIdentity", async () => {
  const material = new TrustBundleMaterial(CORE_FIXTURES.trust_bundle, { effectiveNow: TEST_NOW });
  const verifier = new IdentityVerifier({});
  const credential = ActorAssertionCredential.fromObject(CORE_FIXTURES.actor_assertion.signed_assertion);
  assert.equal(credential.toString(), "ActorAssertionCredential([sealed])");
  const expectation = new ActorAssertionExpectation({
    expectedIssuer: ACTOR_ISSUER,
    expectedAudiences: [ACTOR_AUDIENCE],
    effectiveNow: TEST_NOW,
    trustMaterial: material,
  });
  const identity = await verifier.verify(credential, expectation, options());
  const expected = CORE_FIXTURES.actor_assertion.expected;
  assert.equal(isVerifiedIdentity(identity), true);
  assert.equal(Object.isFrozen(identity), true);
  assert.equal(Object.isFrozen(identity.principal), true);
  assert.equal(Object.isFrozen(identity.verificationEvidence), true);
  assert.equal(identity.actorKind, "END_USER");
  assert.equal(identity.method, "OIDC_USER");
  assert.equal(identity.principalDigest, CORE_FIXTURES.principals.end_user_digest);
  assert.deepEqual(identity.principal, CORE_FIXTURES.principals.end_user);
  assert.equal(identity.identityRevision, CORE_FIXTURES.identity_revision);
  assert.equal(identity.identityEpoch, CORE_FIXTURES.identity_epoch);
  assert.equal(identity.issuer, "https://login.example.test");
  assert.equal(identity.externalSubjectDigest, expected.external_subject_digest);
  assert.equal(identity.verifiedKid, expected.verified_kid);
  assert.equal(identity.keyThumbprint, expected.reference.actor_issuer_key_thumbprint);
  assert.equal(identity.expiresAt.toISOString(), "2026-01-01T00:01:00.000Z");
  assert.deepEqual(identity.assertionReference, expected.reference);
  assert.equal(identity.assertionDigest, expected.assertion_digest);
  assert.equal(identity.executionContextDigest, expected.execution_context_digest);
  assert.equal(identity.actorContext.execution_context_digest, expected.execution_context_digest);
  assert.equal(identity.execution.assertion_reference.assertion_digest, expected.assertion_digest);
  assert.equal(identity.verificationEvidence.method, "OIDC_USER");
  assert.equal(identity.verificationEvidence.issuer, "https://login.example.test");
  assert.equal(identity.verificationEvidence.keyThumbprint, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
  assert.equal(identity.verificationEvidence.sourceRequestId, "0123456789abcdef0123456789abcdef");
  assert.equal(identity.verificationEvidence.verifiedAt.toISOString(), "2026-01-01T00:00:05.000Z");
  assert.equal(identity.verificationEvidence.authTime.toISOString(), "2025-12-31T23:59:00.000Z");
  assert.equal(identity.verificationEvidence.tokenIdDigest, "sha256:" + "2".repeat(64));
  const text = JSON.stringify(identity);
  assert.ok(!text.includes("signatures"));
  const signatureSegment = CORE_FIXTURES.actor_assertion.signed_assertion.signatures[0].split(".")[2];
  assert.ok(!text.includes(signatureSegment));
  assert.ok(!text.includes('"d"'));
});

test("VerifiedIdentity provenance rejects forged construction and prototype copies", () => {
  const fixture = CORE_FIXTURES.actor_assertion.expected;
  const fields = {
    principal: CORE_FIXTURES.principals.end_user,
    principalDigest: CORE_FIXTURES.principals.end_user_digest,
    identityRevision: "11",
    identityEpoch: "2",
    actorKind: "END_USER",
    method: "OIDC_USER",
    issuer: "https://login.example.test",
    externalSubjectDigest: fixture.external_subject_digest,
    verifiedKid: fixture.verified_kid,
    keyThumbprint: fixture.reference.actor_issuer_key_thumbprint,
    expiresAt: TEST_NOW,
    execution: null,
    actorContext: null,
    assertionReference: null,
    assertionDigest: null,
    executionContextDigest: null,
    verificationEvidence: {
      method: "OIDC_USER",
      verifiedAt: TEST_NOW,
      issuer: "https://login.example.test",
      subjectDigest: fixture.external_subject_digest,
      keyThumbprint: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      authTime: null,
      tokenIdDigest: null,
      sourceRequestId: null,
    },
  };
  expectCode(() => new VerifiedIdentity(fields, Symbol("forged")), "invalid_request");
  const copy = Object.create(VerifiedIdentity.prototype);
  Object.assign(copy, fields);
  assert.equal(isVerifiedIdentity(copy), false);
  assert.equal(isVerifiedIdentity({ ...fields }), false);
  assert.equal(isVerifiedIdentity(null), false);
  void ContractError;
});

test("ActorAssertion verification failures keep the frozen S03 primitive error codes", async () => {
  const trust = buildRuntimeFs02();
  const verifier = new IdentityVerifier({});
  const expectation = actorExpectation(trust);
  const call = (assertion, exp = expectation) => verifier.verify(ActorAssertionCredential.fromObject(assertion), exp, options());

  const body = defaultActorAssertionBody();

  // Body issuer differs from the expected issuer.
  const wrongIssuer = signAssertionWith(trust.actorKey, { ...body, issuer: "https://other.example.test" });
  await expectCodeAsync(() => call(wrongIssuer), "integrity_error");

  // Audience mismatch.
  const wrongAudience = signAssertionWith(trust.actorKey, { ...body, audience: ["https://other.example.test"] });
  await expectCodeAsync(() => call(wrongAudience), "integrity_error");

  // Signature produced by another key while claiming the authorized kid.
  const otherKey = ed25519Key("actor-key-runtime");
  const wrongSignature = signAssertionWith(otherKey, body);
  await expectCodeAsync(() => call(wrongSignature), "integrity_error");

  // Tampered signature bytes.
  const tampered = structuredClone(signAssertionWith(trust.actorKey, body));
  const [h, p, s] = tampered.signatures[0].split(".");
  tampered.signatures[0] = `${h}.${p}.${s[0] === "A" ? "B" : "A"}${s.slice(1)}`;
  await expectCodeAsync(() => call(tampered), "integrity_error");

  // Non-canonical signed payload (whitespace JSON) with a valid Ed25519 signature.
  const header = {
    alg: "EdDSA",
    contract_version: "1.0",
    digest_domain: "omni.foundation.actor-assertion.v1",
    kid: trust.actorKey.kid,
    typ: "omni-foundation-actor-assertion+jws",
  };
  const pretty = Buffer.from(JSON.stringify(body, null, 1), "utf8");
  const nonCanonical = { ...structuredClone(body), signatures: [jwsEd25519(trust.actorKey.privateKey, header, pretty)] };
  await expectCodeAsync(() => call(nonCanonical), "integrity_error");

  // Two signatures are rejected by the closed schema.
  const twoSignatures = structuredClone(signAssertionWith(trust.actorKey, body));
  twoSignatures.signatures.push(twoSignatures.signatures[0]);
  await expectCodeAsync(() => call(twoSignatures), "invalid_request");

  // Unknown kid is unauthenticated through the trust view.
  const unknownKid = signAssertionWith({ ...trust.actorKey, kid: "missing-kid" }, body);
  await expectCodeAsync(() => call(unknownKid), "unauthenticated");

  // Body duplicates of identity facts are rejected by the closed S03 schema.
  await expectCodeAsync(async () => call(signAssertionWith(trust.actorKey, { ...body, assertion_reference: { actor_issuer: ACTOR_ISSUER } })), "invalid_request");
  const factsWithReference = structuredClone(body);
  factsWithReference.actor.execution_facts.assertion_reference = null;
  await expectCodeAsync(() => call(signAssertionWith(trust.actorKey, factsWithReference)), "invalid_request");
  const factsWithDigest = structuredClone(body);
  factsWithDigest.actor.execution_facts.execution_context_digest = "sha256:" + "1".repeat(64);
  await expectCodeAsync(() => call(signAssertionWith(trust.actorKey, factsWithDigest)), "invalid_request");

  // CALLER_ONLY is not represented by ActorAssertion in S03.
  const callerOnlyBody = structuredClone(body);
  callerOnlyBody.actor.principal.actor_kind = "CALLER_ONLY";
  callerOnlyBody.actor.principal.end_user = null;
  await expectCodeAsync(() => call(signAssertionWith(trust.actorKey, callerOnlyBody)), "invalid_request");

  // Principal digest mismatch between principal and facts.
  const digestMismatch = structuredClone(body);
  digestMismatch.actor.execution_facts.principal_digest = "sha256:" + "0".repeat(64);
  await expectCodeAsync(() => call(signAssertionWith(trust.actorKey, digestMismatch)), "invalid_request");

  // Non-canonical revision strings fail schema validation.
  const badRevision = structuredClone(body);
  badRevision.actor.execution_facts.identity_revision = "011";
  await expectCodeAsync(() => call(signAssertionWith(trust.actorKey, badRevision)), "invalid_request");

  // Time window failures keep the S03 primitive invalid_request codes.
  await expectCodeAsync(() => call(signAssertionWith(trust.actorKey, {
    ...body, issued_at: "2026-01-01T00:00:16.000Z", not_before: "2026-01-01T00:00:00.000Z", expires_at: "2026-01-01T00:01:00.000Z",
  })), "invalid_request");
  await expectCodeAsync(() => call(signAssertionWith(trust.actorKey, {
    ...body, not_before: "2026-01-01T00:00:11.000Z",
  })), "invalid_request");
  await expectCodeAsync(() => call(signAssertionWith(trust.actorKey, {
    ...body, expires_at: "2026-01-01T00:00:10.000Z",
  })), "invalid_request");
  await expectCodeAsync(() => call(signAssertionWith(trust.actorKey, {
    ...body, issued_at: "2026-01-01T00:00:00.000Z", not_before: "2026-01-01T00:00:00.000Z", expires_at: "2026-01-01T00:02:01.000Z",
  })), "invalid_request");

  // Extensions change the execution digest; credential-looking extensions are rejected.
  const original = await call(signAssertionWith(trust.actorKey, body));
  const changedExtension = structuredClone(body);
  changedExtension.actor.execution_facts.extensions = { "acme.execution": { mode: "other" } };
  const changed = await call(signAssertionWith(trust.actorKey, changedExtension));
  assert.notEqual(changed.executionContextDigest, original.executionContextDigest);
  assert.equal(changed.principalDigest, original.principalDigest);
  for (const extensions of [
    { "acme.access-token": "not-a-value" },
    { "acme.note": "cookie=abc" },
    { "acme.note": "eyJhbGciOiJFZERTQSJ9.e30.c2ln" },
    { "acme.note": "-----BEGIN PRIVATE KEY-----abc" },
    { "acme.authorization": "xyz" },
  ]) {
    const badExtension = structuredClone(body);
    badExtension.actor.execution_facts.extensions = extensions;
    await expectCodeAsync(() => call(signAssertionWith(trust.actorKey, badExtension)), "invalid_request");
  }
});

test("ActorAssertion expectation and trust checks reject disallowed issuer/audience/actor kind", async () => {
  const trust = buildRuntimeFs02();
  const verifier = new IdentityVerifier({});
  const assertion = signAssertionWith(trust.actorKey, defaultActorAssertionBody());
  const call = (exp) => verifier.verify(ActorAssertionCredential.fromObject(assertion), exp, options());

  await expectCodeAsync(() => call(actorExpectation(trust, { expectedIssuer: "https://other.example.test" })), "unauthenticated");
  await expectCodeAsync(() => call(actorExpectation(trust, { expectedAudiences: ["https://other.example.test"] })), "unauthenticated");
  await expectCodeAsync(() => call(actorExpectation(trust, {
    expectedAudiences: Array.from({ length: 2 }, () => ACTOR_AUDIENCE),
  })), "invalid_request");

  // Issuer trust that only allows CALLER_ONLY actor kinds rejects the END_USER assertion.
  const rootKey = ed25519Key("root-k");
  const contentKey = ed25519Key("content-k");
  const actorKey = ed25519Key("actor-k");
  const callerOnlyBundle = buildTrustBundle({
    contentKey,
    keys: [
      keyDescriptor(contentKey, { issuer: "https://trust.example.test", usages: ["CONTENT"] }),
      keyDescriptor(actorKey, { issuer: ACTOR_ISSUER, usages: ["ACTOR"] }),
    ],
    issuerTrusts: [
      issuerTrustDescriptor({ issuer: ACTOR_ISSUER, allowedUsages: ["ACTOR_ASSERTION"], allowedActorKinds: ["CALLER_ONLY"], audiences: [ACTOR_AUDIENCE] }),
    ],
    roots: [{ rootId: "root_fs02", revision: "3", usages: ["CONTENT", "ACTOR"], publicJwk: rootKey.publicJwk }],
  }).bundle;
  const callerOnlyTrust = new TrustBundleMaterial(callerOnlyBundle, { effectiveNow: TEST_NOW });
  const callerOnlyExpectation = new ActorAssertionExpectation({
    expectedIssuer: ACTOR_ISSUER, expectedAudiences: [ACTOR_AUDIENCE], effectiveNow: TEST_NOW, trustMaterial: callerOnlyTrust,
  });
  const callerOnlyAssertion = signAssertionWith({ ...actorKey }, defaultActorAssertionBody());
  await expectCodeAsync(
    () => verifier.verify(ActorAssertionCredential.fromObject(callerOnlyAssertion), callerOnlyExpectation, options()),
    "unauthenticated",
  );

  // A key with the wrong usage is rejected by the trust view.
  const wrongUsageKey = ed25519Key("actor-wrong-usage");
  const wrongUsageBundle = buildTrustBundle({
    contentKey,
    keys: [
      keyDescriptor(contentKey, { issuer: "https://trust.example.test", usages: ["CONTENT"] }),
      keyDescriptor(wrongUsageKey, { issuer: ACTOR_ISSUER, usages: ["WORKLOAD"] }),
    ],
    issuerTrusts: [
      issuerTrustDescriptor({ issuer: ACTOR_ISSUER, allowedUsages: ["ACTOR_ASSERTION"], allowedActorKinds: ["END_USER"], audiences: [ACTOR_AUDIENCE] }),
    ],
    roots: [{ rootId: "root_fs02", revision: "3", usages: ["CONTENT", "ACTOR", "WORKLOAD"], publicJwk: rootKey.publicJwk }],
  }).bundle;
  const wrongUsageTrust = new TrustBundleMaterial(wrongUsageBundle, { effectiveNow: TEST_NOW });
  const wrongUsageExpectation = new ActorAssertionExpectation({
    expectedIssuer: ACTOR_ISSUER, expectedAudiences: [ACTOR_AUDIENCE], effectiveNow: TEST_NOW, trustMaterial: wrongUsageTrust,
  });
  await expectCodeAsync(
    () => verifier.verify(ActorAssertionCredential.fromObject(signAssertionWith(wrongUsageKey, defaultActorAssertionBody())), wrongUsageExpectation, options()),
    "unauthenticated",
  );

  // Revoked actor key is rejected.
  const revokedActorKey = ed25519Key("actor-revoked");
  const revokedBundle = buildTrustBundle({
    contentKey,
    keys: [
      keyDescriptor(contentKey, { issuer: "https://trust.example.test", usages: ["CONTENT"] }),
      keyDescriptor(revokedActorKey, { issuer: ACTOR_ISSUER, usages: ["ACTOR"], state: "REVOKED" }),
    ],
    issuerTrusts: [
      issuerTrustDescriptor({ issuer: ACTOR_ISSUER, allowedUsages: ["ACTOR_ASSERTION"], allowedActorKinds: ["END_USER"], audiences: [ACTOR_AUDIENCE] }),
    ],
    roots: [{ rootId: "root_fs02", revision: "3", usages: ["CONTENT", "ACTOR"], publicJwk: rootKey.publicJwk }],
  }).bundle;
  const revokedTrust = new TrustBundleMaterial(revokedBundle, { effectiveNow: TEST_NOW });
  const revokedExpectation = new ActorAssertionExpectation({
    expectedIssuer: ACTOR_ISSUER, expectedAudiences: [ACTOR_AUDIENCE], effectiveNow: TEST_NOW, trustMaterial: revokedTrust,
  });
  await expectCodeAsync(
    () => verifier.verify(ActorAssertionCredential.fromObject(signAssertionWith(revokedActorKey, defaultActorAssertionBody())), revokedExpectation, options()),
    "unauthenticated",
  );

  // ActorAssertion never echoes its signed payload in errors.
  const error = await expectCodeAsync(
    () => verifier.verify(ActorAssertionCredential.fromObject(signAssertionWith({ ...trust.actorKey, kid: "missing-kid" }, defaultActorAssertionBody())), actorExpectation(trust), options()),
    "unauthenticated",
  );
  assert.ok(!error.message.includes("signatures"));
  assert.ok(!error.message.includes("assertion-alice"));
});

test("OIDC mapping boundary validates digests, actor kind, revision and failure classes", async () => {
  const config = new OidcTrustConfig({
    issuer: OIDC_FIXTURE.issuer,
    allowedAudiences: OIDC_FIXTURE.allowed_audiences,
    allowedClientIds: OIDC_FIXTURE.allowed_client_ids,
    jwksUrl: OIDC_FIXTURE.jwks_url,
    forTestsOnly: true,
  });
  const fetcher = new StaticJwksFetcher({
    status: 200,
    contentType: "application/json",
    body: new TextEncoder().encode(JSON.stringify(OIDC_FIXTURE.jwks)),
    finalUrl: OIDC_FIXTURE.jwks_url,
  });
  const verifier = new IdentityVerifier({ oidcTrust: [config], jwksFetcher: fetcher });
  const credential = OidcCredential.fromString(OIDC_FIXTURE.jwt);
  const expectationFor = (mapping, overrides = {}) => new OidcIdentityExpectation({
    issuer: OIDC_FIXTURE.issuer,
    audience: OIDC_FIXTURE.audience,
    tenantId: OIDC_FIXTURE.tenant_id,
    expectedActorKind: "CALLER_ONLY",
    effectiveNow: TEST_NOW,
    mappingSource: mapping,
    ...overrides,
  });
  const call = (mapping, overrides) => verifier.verify(credential, expectationFor(mapping, overrides), options());

  const callers = mappingFromPrincipal(CORE_FIXTURES.principals.caller_only);
  const good = await call(new StaticMappingSource(callers));
  assert.equal(good.actorKind, "CALLER_ONLY");
  assert.equal(good.method, "OAUTH_CLIENT");
  assert.equal(good.principalDigest, CORE_FIXTURES.principals.caller_only_digest);
  const callersEndUser = mappingFromPrincipal(CORE_FIXTURES.principals.end_user);
  const endUser = await call(new StaticMappingSource(callersEndUser), { expectedActorKind: "END_USER" });
  assert.equal(endUser.actorKind, "END_USER");
  assert.equal(endUser.method, "OIDC_USER");
  assert.equal(endUser.principalDigest, CORE_FIXTURES.principals.end_user_digest);
  assert.equal(endUser.execution, null);
  assert.equal(endUser.assertionReference, null);

  const badDigest = { ...callers, principalDigest: "sha256:" + "0".repeat(64) };
  await expectCodeAsync(() => call(new StaticMappingSource(badDigest)), "integrity_error");
  await expectCodeAsync(() => call(new StaticMappingSource(callers), { expectedActorKind: "END_USER" }), "integrity_error");
  await expectCodeAsync(() => call(new StaticMappingSource({ ...callers, identityRevision: "011" })), "integrity_error");
  await expectCodeAsync(() => call(new StaticMappingSource({ ...callers, identityEpoch: "1.5" })), "integrity_error");
  await expectCodeAsync(() => call(new StaticMappingSource({ ...callers, principal: { broken: true } })), "integrity_error");
  await expectCodeAsync(() => call(new StaticMappingSource("not-an-object")), "integrity_error");
  await expectCodeAsync(() => call(new StaticMappingSource({ ...callers, principal: { ...callers.principal, tenant_id: "tenant-b" } })), "integrity_error");
  // CALLER_ONLY principal carrying an end_user is structurally inconsistent.
  await expectCodeAsync(() => call(new StaticMappingSource({
    principal: {
      ...structuredClone(CORE_FIXTURES.principals.caller_only),
      end_user: structuredClone(CORE_FIXTURES.principals.end_user.end_user),
    },
    principalDigest: CORE_FIXTURES.principals.caller_only_digest,
    identityRevision: "11",
    identityEpoch: "2",
  })), "integrity_error");

  const forbiddenSource = new StaticMappingSource(callers);
  forbiddenSource.error = new ContractError("forbidden", "mapping disabled");
  await expectCodeAsync(() => call(forbiddenSource), "forbidden");
  const downSource = new StaticMappingSource(callers);
  downSource.error = new Error("connection refused");
  await expectCodeAsync(() => call(downSource), "unavailable");
  const timeoutSource = new StaticMappingSource(callers);
  const timeoutError = new Error("mapping timed out");
  timeoutError.name = "TimeoutError";
  timeoutSource.error = timeoutError;
  await expectCodeAsync(() => call(timeoutSource), "timeout");
  const unavailableContract = new StaticMappingSource(callers);
  unavailableContract.error = new ContractError("unavailable", "mapping unavailable");
  await expectCodeAsync(() => call(unavailableContract), "unavailable");
  const cancelledSource = new StaticMappingSource(callers);
  cancelledSource.error = new ContractError("cancelled", "cancelled");
  await expectCodeAsync(() => call(cancelledSource), "cancelled");

  // Unknown hint-like members are rejected at expectation construction.
  expectCode(() => expectationFor(new StaticMappingSource(callers), { userHint: "admin" }), "invalid_request");
  expectCode(() => expectationFor(new StaticMappingSource(callers), { tenantHint: "tenant-b" }), "invalid_request");
  // Credentials are opaque wrappers; a plain token string is rejected.
  await expectCodeAsync(() => verifier.verify(OIDC_FIXTURE.jwt, expectationFor(new StaticMappingSource(callers)), options()), "invalid_request");
  await expectCodeAsync(() => verifier.verify(123, expectationFor(new StaticMappingSource(callers)), options()), "invalid_request");

  // Errors never echo the raw token.
  const badSignature = `${OIDC_FIXTURE.jwt.slice(0, -1)}${OIDC_FIXTURE.jwt.endsWith("A") ? "B" : "A"}`;
  const error = await expectCodeAsync(
    () => verifier.verify(OidcCredential.fromString(badSignature), expectationFor(new StaticMappingSource(callers)), options()),
    "unauthenticated",
  );
  assert.ok(!error.message.includes("eyJ"));
  assert.ok(!error.message.includes(OIDC_FIXTURE.jwt.slice(0, 16)));
});

test("OIDC identity verification rejects an unconfigured expectation issuer with invalid_request (R3)", async () => {
  const config = new OidcTrustConfig({
    issuer: OIDC_FIXTURE.issuer,
    allowedAudiences: OIDC_FIXTURE.allowed_audiences,
    jwksUrl: OIDC_FIXTURE.jwks_url,
  });
  const verifier = new IdentityVerifier({ oidcTrust: [config], jwksFetcher: new StaticJwksFetcher({
    status: 200, contentType: "application/json",
    body: new TextEncoder().encode(JSON.stringify(OIDC_FIXTURE.jwks)), finalUrl: OIDC_FIXTURE.jwks_url,
  }) });
  const expectation = new OidcIdentityExpectation({
    issuer: "https://unconfigured.example.test/realms/x",
    audience: OIDC_FIXTURE.audience,
    tenantId: OIDC_FIXTURE.tenant_id,
    expectedActorKind: "CALLER_ONLY",
    effectiveNow: TEST_NOW,
    mappingSource: new StaticMappingSource(mappingFromPrincipal(CORE_FIXTURES.principals.caller_only)),
  });
  await expectCodeAsync(
    () => verifier.verify(OidcCredential.fromString(OIDC_FIXTURE.jwt), expectation, options()),
    "invalid_request",
  );
  // An ActorAssertion-only verifier rejects OIDC credentials as unconfigured.
  const actorOnly = new IdentityVerifier({});
  await expectCodeAsync(
    () => actorOnly.verify(OidcCredential.fromString(OIDC_FIXTURE.jwt), new OidcIdentityExpectation({
      issuer: OIDC_FIXTURE.issuer, audience: OIDC_FIXTURE.audience, tenantId: OIDC_FIXTURE.tenant_id,
      expectedActorKind: "CALLER_ONLY", effectiveNow: TEST_NOW, mappingSource: expectation.mappingSource,
    }), options()),
    "invalid_request",
  );
  void WORKLOAD_AUDIENCE;
});
