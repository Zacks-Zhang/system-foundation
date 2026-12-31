import assert from "node:assert/strict";
import test from "node:test";
import { createHash, sign as cryptoSign } from "node:crypto";

import {
  authorizationScopeDigest,
  canonicalize,
  contextEnvelopeDigest,
  executionContextDigest,
  fieldProjectionDigest,
  principalContextDigest,
  rawEnvelopeDigest,
  requestBindingDigest,
} from "@foundation/sdk-core";
import {
  Cancellation,
  ContextFactory,
  ContextVerifyExpectation,
  ContractError,
  Deadline,
  IdentityVerifier,
  KeyMetadata,
  KeyPurpose,
  OidcCredential,
  OidcIdentityExpectation,
  OidcTrustConfig,
  Signature,
  SigningKeyBinding,
  PortBinding,
  VerifiedContextMaterial,
  VerifiedIdentity,
} from "../../dist/index.js";
import {
  ACTOR_ISSUER,
  CORE_FIXTURES,
  OIDC_FIXTURE,
  TEST_NOW,
  TRACEPARENT,
  WORKLOAD_AUDIENCE,
  WORKLOAD_ISSUER,
  WORKLOAD_NEXT_AUDIENCE,
  StaticJwksFetcher,
  StaticMappingSource,
  StaticMaterialSource,
  TestKeyProvider,
  TimeoutError,
  attenuableChildScope,
  b64url,
  buildRuntimeFs02,
  buildTestSdkConfig,
  callerOnlyActorContext,
  contextScopeFixture,
  decodeJwsPayload,
  expectContractError,
  expectContractErrorAsync,
  frozenVectorTrustMaterial,
  mappingFromPrincipal,
  materialFromTrust,
  runtimeContextSetup,
  scopeOptionsFor,
  verifyActorFixtureWithRuntimeTrust,
  contextVector,
} from "../fs02-support.mjs";

const WORKLOAD_ID = "wl_docs";

function options(clock) {
  return {
    deadline: new Deadline(clock.monotonic() + 60_000_000_000n),
    cancellation: new Cancellation(),
  };
}

function signingKeyFor(setup, overrides = {}) {
  return new SigningKeyBinding({
    keyRef: setup.keyRef,
    kid: setup.trust.workloadKey.kid,
    issuer: WORKLOAD_ISSUER,
    workloadId: WORKLOAD_ID,
    thumbprint: setup.trust.workloadKey.thumbprint,
    ...overrides,
  });
}

function harness(overrides = {}) {
  const setup = runtimeContextSetup(overrides.trust ? { trust: overrides.trust } : {});
  const material = overrides.material ?? setup.material;
  const source = new StaticMaterialSource(material);
  const signingKey = signingKeyFor(setup, overrides.signingKey ?? {});
  const factory = new ContextFactory({ config: setup.config, signingKey, materialSource: source });
  return { ...setup, material, source, signingKey, factory };
}

async function actorIdentity(setup) {
  const fixture = verifyActorFixtureWithRuntimeTrust(setup.trust);
  const identity = await fixture.verifier.verify(fixture.credential, fixture.expectation, options(setup.clock));
  return identity;
}

async function callerOnlyIdentity(setup) {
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
  return verifier.verify(
    OidcCredential.fromString(OIDC_FIXTURE.jwt),
    new OidcIdentityExpectation({
      issuer: OIDC_FIXTURE.issuer,
      audience: OIDC_FIXTURE.audience,
      tenantId: OIDC_FIXTURE.tenant_id,
      expectedActorKind: "CALLER_ONLY",
      effectiveNow: TEST_NOW,
      mappingSource: new StaticMappingSource(mappingFromPrincipal(CORE_FIXTURES.principals.caller_only)),
    }),
    options(setup.clock),
  );
}

function createOptions(clock, overrides = {}) {
  return {
    audience: WORKLOAD_AUDIENCE,
    ttl: 30,
    traceparent: TRACEPARENT,
    ...options(clock),
    ...overrides,
  };
}

function verifyExpectation(material, overrides = {}) {
  return new ContextVerifyExpectation({
    material,
    expectedIssuer: WORKLOAD_ISSUER,
    expectedWorkloadId: WORKLOAD_ID,
    expectedAudience: WORKLOAD_AUDIENCE,
    effectiveNow: TEST_NOW,
    ...overrides,
  });
}

function jwsEd25519(privateKey, header, payloadBytes) {
  const headerSegment = b64url(canonicalize(header));
  const payloadSegment = b64url(payloadBytes);
  const signature = cryptoSign(null, Buffer.from(`${headerSegment}.${payloadSegment}`, "ascii"), privateKey);
  return `${headerSegment}.${payloadSegment}.${b64url(signature)}`;
}

function resign(trust, payload, headerOverrides = {}) {
  const header = {
    alg: "EdDSA",
    contract_version: "1.0",
    digest_domain: "omni.foundation.context-envelope.v1",
    kid: trust.workloadKey.kid,
    typ: "omni-context-envelope+jws",
    ...headerOverrides,
  };
  return jwsEd25519(trust.workloadKey.privateKey, header, canonicalize(payload));
}

function actorContextFor(principal, execution) {
  const principalDigest = principalContextDigest(principal);
  const withDigest = { ...execution, principal_digest: principalDigest };
  return {
    schema: "omni.foundation.actor-context.v1",
    contract_version: "1.0",
    principal: structuredClone(principal),
    execution: withDigest,
    principal_digest: principalDigest,
    execution_context_digest: executionContextDigest(withDigest),
  };
}

function dataScope(expression) {
  const body = {
    scope_id: "scope-a",
    resource_type: "urn:omni:resource:documents:document",
    expression,
    required_features: [],
    attribute_schema_digest: "sha256:" + "5".repeat(64),
    policy_revision: "7",
  };
  // Same domain as sdk-core data scope digests.
  const domain = Buffer.from("omni.foundation.data-scope.v1", "utf8");
  const canonical = Buffer.from(canonicalize(body));
  return {
    ...body,
    scope_digest: "sha256:" + createHash("sha256").update(Buffer.concat([domain, Buffer.from([0]), canonical])).digest("hex"),
  };
}

const TENANT_A = { op: "EQ", args: [{ kind: "ATTR", source: "TENANT", name: "tenant_id" }, { kind: "LITERAL", type: "STRING", value: "tenant-a" }] };
const CALLER_A = { op: "EQ", args: [{ kind: "ATTR", source: "CALLER", name: "caller_id" }, { kind: "LITERAL", type: "STRING", value: "caller-a" }] };
function orderExpressions(values) {
  return [...values].sort((left, right) => Buffer.compare(Buffer.from(canonicalize(left)), Buffer.from(canonicalize(right))));
}

test("ContextFactory.create signs END_USER and CALLER_ONLY envelopes verified by ContextFactory.verify", async () => {
  const h = harness();
  const identity = await actorIdentity(h);
  const { scope, binding, scopeOptions } = contextScopeFixture(h.material);
  const envelope = await h.factory.create(identity, identity.actorContext, scope, binding, createOptions(h.clock));
  assert.equal(typeof envelope, "string");
  assert.equal(envelope.split(".").length, 3);
  const payload = decodeJwsPayload(envelope);
  const nowSeconds = Math.floor(TEST_NOW.getTime() / 1000);
  assert.equal(payload.schema, "omni.foundation.context-envelope.v1");
  assert.equal(payload.iss, WORKLOAD_ISSUER);
  assert.equal(payload.sub, WORKLOAD_ID);
  assert.equal(payload.aud, WORKLOAD_AUDIENCE);
  assert.equal(payload.iat, nowSeconds);
  assert.equal(payload.nbf, nowSeconds);
  assert.equal(payload.exp, nowSeconds + 30);
  assert.equal(payload.not_after, "2026-01-01T00:00:30.000Z");
  assert.match(payload.jti, /^jti_[0-9a-f]{32}$/);
  assert.deepEqual(payload.actor, identity.actorContext);
  assert.equal(payload.assertion_digest, identity.assertionReference.assertion_digest);
  assert.equal(payload.policy_revision, "12");
  assert.equal(payload.trust_revision, "13");
  assert.equal(payload.identity_revision, identity.identityRevision);
  assert.equal(payload.fence_epoch, null);
  assert.equal(payload.hop, 0);
  assert.equal(payload.parent_envelope_digest, null);
  assert.equal(payload.traceparent, TRACEPARENT);
  assert.deepEqual(payload.extensions, {});
  assert.equal(authorizationScopeDigest(payload.authorization_scope, scopeOptions), authorizationScopeDigest(scope, scopeOptions));
  assert.equal(payload.request_binding.operation_digest, scope.operation_digest);
  assert.ok(!envelope.includes("signatures"));

  const verified = h.factory.verify(envelope, verifyExpectation(h.material));
  assert.equal(verified.verifiedKid, h.trust.workloadKey.kid);
  assert.equal(verified.rawEnvelopeDigest, rawEnvelopeDigest(envelope));
  assert.equal(verified.payloadDigest, contextEnvelopeDigest(payload));
  assert.equal(verified.requestBindingDigest, requestBindingDigest(binding));
  assert.equal(verified.scope.digest, authorizationScopeDigest(scope, scopeOptions));
  assert.equal(verified.actor.value.principal_digest, identity.principalDigest);
  assert.equal(verified.authorizationScope.digest, verified.scope.digest);

  // Every physical call generates a fresh jti.
  const second = await h.factory.create(identity, identity.actorContext, scope, binding, createOptions(h.clock));
  const secondPayload = decodeJwsPayload(second);
  assert.notEqual(secondPayload.jti, payload.jti);
  assert.equal(secondPayload.exp, payload.exp);
  h.factory.verify(second, verifyExpectation(h.material));

  // CALLER_ONLY with all-null session/delegation/reference and null assertion_digest.
  const caller = await callerOnlyIdentity(h);
  assert.equal(caller.actorKind, "CALLER_ONLY");
  const callerExecution = callerOnlyActorContext(CORE_FIXTURES.principals.caller_only, {
    identityRevision: caller.identityRevision, identityEpoch: caller.identityEpoch,
  });
  const callerEnvelope = await h.factory.create(caller, callerExecution, scope, binding, createOptions(h.clock, {
    audience: [WORKLOAD_AUDIENCE, WORKLOAD_NEXT_AUDIENCE],
    ttl: 50,
    notAfter: "2026-01-01T00:00:50.000Z",
    extensions: { "acme.trace": { request: "one" } },
  }));
  const callerPayload = decodeJwsPayload(callerEnvelope);
  assert.equal(callerPayload.assertion_digest, null);
  assert.deepEqual(callerPayload.aud, [WORKLOAD_AUDIENCE, WORKLOAD_NEXT_AUDIENCE]);
  assert.equal(callerPayload.exp, nowSeconds + 50);
  assert.equal(callerPayload.not_after, "2026-01-01T00:00:50.000Z");
  assert.deepEqual(callerPayload.extensions, { "acme.trace": { request: "one" } });
  const callerVerified = h.factory.verify(callerEnvelope, verifyExpectation(h.material));
  assert.equal(callerVerified.actor.value.principal.actor_kind, "CALLER_ONLY");
  const compact = await h.factory.create(caller, callerExecution, scope, binding, createOptions(h.clock, { ttl: 50 }));
  assert.equal(decodeJwsPayload(compact).exp, TEST_NOW.getTime() / 1000 + 50);
});

test("ContextFactory.create enforces identity, execution and scope invariants", async () => {
  const h = harness();
  const identity = await actorIdentity(h);
  const { scope, binding, scopeOptions } = contextScopeFixture(h.material);
  const create = (id, execution, sc, bd, opts) => h.factory.create(id, execution, sc, bd, createOptions(h.clock, opts));
  const call = (id, execution, sc, bd, opts) => create(id, execution, sc, bd, opts);

  // Forged identities never reach scope validation.
  const forged = { ...identity };
  await expectContractErrorAsync(() => call(forged, identity.actorContext, scope, binding), "invalid_request");
  const proto = Object.create(VerifiedIdentity.prototype);
  await expectContractErrorAsync(() => call(proto, identity.actorContext, scope, binding), "invalid_request");

  // Principal / actor kind / assertion reference consistency.
  await expectContractErrorAsync(() => call(identity, identity.actorContext, { ...scope, action: "urn:omni:action:other:read" }, binding), "invalid_request");
  await expectContractErrorAsync(() => call(identity, identity.actorContext, scope, { ...binding, operation_digest: "sha256:" + "1".repeat(64) }), "context_mismatch");
  await expectContractErrorAsync(() => call(identity, identity.actorContext, { ...scope, parent_scope_digest: "sha256:" + "2".repeat(64) }, binding), "invalid_request");

  const execution = structuredClone(identity.actorContext.execution);
  const principal = identity.principal;
  const withNullReference = actorContextFor(principal, { ...execution, assertion_reference: null });
  await expectContractErrorAsync(() => call(identity, withNullReference, scope, binding), "integrity_error");
  const withNullSession = actorContextFor(principal, { ...execution, session: null });
  await expectContractErrorAsync(() => call(identity, withNullSession, scope, binding), "invalid_request");
  const revokedSession = actorContextFor(principal, {
    ...execution,
    session: { ...execution.session, state: "REVOKED" },
  });
  await expectContractErrorAsync(() => call(identity, revokedSession, scope, binding), "forbidden");
  const otherReference = {
    ...execution.assertion_reference,
    assertion_digest: "sha256:" + "3".repeat(64),
  };
  const mismatchedReference = actorContextFor(principal, { ...execution, assertion_reference: otherReference });
  await expectContractErrorAsync(() => call(identity, mismatchedReference, scope, binding), "integrity_error");
  const changedPrincipal = { ...principal, caller_id: "caller-other" };
  const changedExecution = { ...execution, principal_digest: principalContextDigest(changedPrincipal) };
  await expectContractErrorAsync(() => call(identity, actorContextFor(changedPrincipal, changedExecution), scope, binding), "integrity_error");
  const otherKind = { ...principal, actor_kind: "CALLER_ONLY", end_user: null };
  await expectContractErrorAsync(() => call(identity, actorContextFor(otherKind, {
    ...execution, session: null, delegation: null, assertion_reference: null,
  }), scope, binding), "integrity_error");

  // CALLER_ONLY must not carry an assertion reference.
  const caller = await callerOnlyIdentity(h);
  const callerExecution = callerOnlyActorContext(CORE_FIXTURES.principals.caller_only, {
    identityRevision: caller.identityRevision, identityEpoch: caller.identityEpoch,
  });
  const callerWithReference = actorContextFor(callerExecution.principal, {
    ...callerExecution.execution,
    assertion_reference: identity.assertionReference,
  });
  await expectContractErrorAsync(() => call(caller, callerWithReference, scope, binding), "integrity_error");
  const callerWithSession = actorContextFor(callerExecution.principal, {
    ...callerExecution.execution,
    session: execution.session,
  });
  await expectContractErrorAsync(() => call(caller, callerWithSession, scope, binding), "invalid_request");

  // TTL, expiry, not_after and traceparent bounds.
  await expectContractErrorAsync(() => call(identity, identity.actorContext, scope, binding, { ttl: 0 }), "invalid_request");
  await expectContractErrorAsync(() => call(identity, identity.actorContext, scope, binding, { ttl: -1 }), "invalid_request");
  await expectContractErrorAsync(() => call(identity, identity.actorContext, scope, binding, { ttl: 121 }), "invalid_request");
  await expectContractErrorAsync(() => call(identity, identity.actorContext, scope, binding, { ttl: 1.5 }), "invalid_request");
  // identity.expiresAt is 2026-01-01T00:01:00Z, so ttl 50 reaches it exactly and ttl 51 exceeds it.
  const boundary = await call(identity, identity.actorContext, scope, binding, { ttl: 50 });
  assert.equal(decodeJwsPayload(boundary).exp, Math.floor(TEST_NOW.getTime() / 1000) + 50);
  await expectContractErrorAsync(() => call(identity, identity.actorContext, scope, binding, { ttl: 51 }), "invalid_request");
  await expectContractErrorAsync(() => call(identity, identity.actorContext, scope, binding, { notAfter: "2026-01-01T00:00:20.000Z" }), "invalid_request");
  await expectContractErrorAsync(() => call(identity, identity.actorContext, scope, binding, { notAfter: "2026-01-01T00:00:45.000Z" }), "forbidden");
  await expectContractErrorAsync(() => call(identity, identity.actorContext, scope, binding, { notAfter: "tomorrow" }), "invalid_request");
  await expectContractErrorAsync(() => call(identity, identity.actorContext, scope, binding, { traceparent: "00-00000000000000000000000000000000-2222222222222222-01" }), "invalid_request");
  await expectContractErrorAsync(() => call(identity, identity.actorContext, scope, binding, { audience: "not-a-uri" }), "invalid_request");
  await expectContractErrorAsync(() => call(identity, identity.actorContext, scope, binding, { audience: "https://other.example.test" }), "unauthenticated");

  // Unsafe extensions are rejected by the credential scan or closed schema.
  await expectContractErrorAsync(() => call(identity, identity.actorContext, scope, binding, {
    extensions: { "acme.note": "Bearer abc.def" },
  }), "invalid_request");
  await expectContractErrorAsync(() => call(identity, identity.actorContext, scope, binding, {
    extensions: { "Bad-Key": "x" },
  }), "invalid_request");
  await expectContractErrorAsync(() => call(identity, identity.actorContext, scope, binding, {
    extensions: { "acme.note": "eyJhbGciOiJFZERTQSJ9.e30.c2ln" },
  }), "invalid_request");
});

test("ContextFactory validates signing key metadata and KeyProvider failures", async () => {
  const h = harness();
  const identity = await actorIdentity(h);
  const { scope, binding } = contextScopeFixture(h.material);
  const call = (opts = {}, factory = h.factory) => factory.create(identity, identity.actorContext, scope, binding, createOptions(h.clock, opts));

  // Configuration failures.
  const bindingOther = new PortBinding("trust_prod", "docs", "wl_docs");
  const noEnvelopeProvider = new TestKeyProvider(bindingOther, [], {
    purposes: new Set([KeyPurpose.ASYNC_CONTEXT_RECORD]),
  });
  expectContractError(() => buildTestSdkConfig({ clock: h.clock, keyProvider: noEnvelopeProvider }), "invalid_configuration");
  const envelopeProvider = new TestKeyProvider(bindingOther, [], {
    purposes: new Set([KeyPurpose.CONTEXT_ENVELOPE, KeyPurpose.ASYNC_CONTEXT_RECORD]),
  });
  const otherConfig = buildTestSdkConfig({
    clock: h.clock,
    keyProvider: envelopeProvider,
    requiredKeyPurposes: new Set([KeyPurpose.ASYNC_CONTEXT_RECORD]),
  });
  expectContractError(() => new ContextFactory({
    config: otherConfig,
    signingKey: h.signingKey,
    materialSource: h.source,
  }), "invalid_configuration");
  expectContractError(() => new ContextFactory({ config: h.config, signingKey: h.signingKey, materialSource: {} }), "invalid_configuration");
  expectContractError(() => new SigningKeyBinding({
    keyRef: "k", kid: "kid", issuer: WORKLOAD_ISSUER, workloadId: WORKLOAD_ID, thumbprint: "short",
  }), "invalid_configuration");
  const mismatchedKey = signingKeyFor(h, { workloadId: "other_workload" });
  expectContractError(() => new ContextFactory({
    config: h.config, signingKey: mismatchedKey, materialSource: h.source,
  }), "invalid_configuration");

  // publicMetadata failures and mismatches.
  h.keyProvider.failNextMetadata = new Error("metadata down");
  await expectContractErrorAsync(() => call(), "unavailable");
  h.keyProvider.failNextMetadata = new TimeoutError("metadata timeout");
  await expectContractErrorAsync(() => call(), "timeout");
  h.keyProvider.metadataOverride = () => ({ not: "metadata" });
  await expectContractErrorAsync(() => call(), "integrity_error");
  h.keyProvider.metadataOverride = () => new KeyMetadata("other-ref", h.trust.workloadKey.publicJwk, h.trust.workloadKey.thumbprint, h.keyProvider.purposes);
  await expectContractErrorAsync(() => call(), "integrity_error");
  const otherKey = (await import("../fs02-support.mjs")).ed25519Key("other-key");
  h.keyProvider.metadataOverride = () => new KeyMetadata(h.keyRef, otherKey.publicJwk, otherKey.thumbprint, h.keyProvider.purposes);
  await expectContractErrorAsync(() => call(), "integrity_error");
  h.keyProvider.metadataOverride = () => new KeyMetadata(h.keyRef, h.trust.workloadKey.publicJwk, h.trust.workloadKey.thumbprint, new Set([KeyPurpose.ASYNC_CONTEXT_RECORD]));
  await expectContractErrorAsync(() => call(), "forbidden");
  h.keyProvider.metadataOverride = null;

  // Signing failures and invalid Signature results.
  h.keyProvider.failNextSign = new Error("sign down");
  await expectContractErrorAsync(() => call(), "unavailable");
  h.keyProvider.failNextSign = new TimeoutError("sign timeout");
  await expectContractErrorAsync(() => call(), "timeout");
  h.keyProvider.signOverride = (keyRef, payload, purpose) => new Signature("other-ref", purpose, "EdDSA", new Uint8Array(64));
  await expectContractErrorAsync(() => call(), "integrity_error");
  h.keyProvider.signOverride = (keyRef, payload, purpose) => new Signature(keyRef, KeyPurpose.ASYNC_CONTEXT_RECORD, "EdDSA", new Uint8Array(64));
  await expectContractErrorAsync(() => call(), "integrity_error");
  h.keyProvider.signOverride = (keyRef, payload, purpose) => new Signature(keyRef, purpose, "EdDSA", new Uint8Array(63));
  await expectContractErrorAsync(() => call(), "integrity_error");
  h.keyProvider.signOverride = (keyRef, payload, purpose) => new Signature(keyRef, purpose, "RS256", new Uint8Array(64));
  await expectContractErrorAsync(() => call(), "invalid_request");
  h.keyProvider.signOverride = null;

  // Cancellation before signing.
  const cancelled = new Cancellation();
  cancelled.cancel("test");
  await expectContractErrorAsync(() => call({ cancellation: cancelled }), "cancelled");

  // Signing key absent from the material TrustBundle.
  const otherTrust = buildRuntimeFs02();
  const otherMaterial = materialFromTrust(otherTrust);
  const source = new StaticMaterialSource(otherMaterial);
  const factory = new ContextFactory({ config: h.config, signingKey: h.signingKey, materialSource: source });
  await expectContractErrorAsync(() => call({}, factory), "unauthenticated");

  // Material source returning the wrong type.
  const badSource = new StaticMaterialSource(h.material);
  badSource.material = { not: "material" };
  const badFactory = new ContextFactory({ config: h.config, signingKey: h.signingKey, materialSource: badSource });
  await expectContractErrorAsync(() => call({}, badFactory), "integrity_error");

  // A valid call still succeeds after all fault paths.
  const ok = await call();
  h.factory.verify(ok, verifyExpectation(h.material));
});

test("ContextFactory.verify refuses I/O, re-validates the bundle per call and matches frozen vectors", async () => {
  const h = harness();
  const identity = await actorIdentity(h);
  const { scope, binding } = contextScopeFixture(h.material);
  const envelope = await h.factory.create(identity, identity.actorContext, scope, binding, createOptions(h.clock));

  // No-io probe: ports, clock, material source and fetch must remain untouched.
  const savedWall = h.clock.wallTime.bind(h.clock);
  let clockCalls = 0;
  h.clock.wallTime = () => { clockCalls += 1; throw new Error("clock must not be read by verify"); };
  const savedMetadata = h.keyProvider.publicMetadata.bind(h.keyProvider);
  let keyCalls = 0;
  h.keyProvider.publicMetadata = async () => { keyCalls += 1; throw new Error("key provider must not be called"); };
  h.keyProvider.sign = async () => { keyCalls += 1; throw new Error("key provider must not sign"); };
  const savedMaterial = h.source.currentMaterial.bind(h.source);
  let materialCalls = 0;
  h.source.currentMaterial = () => { materialCalls += 1; throw new Error("material source must not be read"); };
  const originalFetch = globalThis.fetch;
  let fetchCalls = 0;
  globalThis.fetch = () => { fetchCalls += 1; throw new Error("network must not be used by verify"); };
  try {
    const first = h.factory.verify(envelope, verifyExpectation(h.material));
    const second = h.factory.verify(envelope, verifyExpectation(h.material));
    assert.equal(first.rawEnvelopeDigest, second.rawEnvelopeDigest);
    assert.equal(first.scope.digest, second.scope.digest);
    assert.equal(clockCalls, 0);
    assert.equal(keyCalls, 0);
    assert.equal(materialCalls, 0);
    assert.equal(fetchCalls, 0);
  } finally {
    h.clock.wallTime = savedWall;
    h.keyProvider.publicMetadata = savedMetadata;
    h.source.currentMaterial = savedMaterial;
    globalThis.fetch = originalFetch;
  }

  // Frozen context.envelope.accept vector against a real 2024 trust bundle.
  const frozen = frozenVectorTrustMaterial();
  const frozenFactory = new ContextFactory({ config: h.config, signingKey: h.signingKey, materialSource: new StaticMaterialSource(frozen.material) });
  const vector = contextVector("context.envelope.accept");
  const frozenVerified = frozenFactory.verify(frozen.input.jws, new ContextVerifyExpectation({
    material: frozen.material,
    expectedIssuer: frozen.input.expected_issuer,
    expectedWorkloadId: frozen.input.expected_workload_id,
    expectedAudience: frozen.input.expected_audience,
    effectiveNow: frozen.effectiveNow,
  }));
  assert.equal(frozenVerified.scope.digest, vector.expected.scope_digest);
  assert.equal(frozenVerified.rawEnvelopeDigest, vector.expected.raw_envelope_digest);
  assert.equal(frozenVerified.requestBindingDigest, vector.expected.request_binding_digest);
  assert.equal(frozenVerified.verifiedKid, vector.expected.verified_kid);
  assert.equal(frozenVerified.payload.jti, vector.expected.jti);

  // Every frozen context.envelope.reject-* vector keeps its expected error_code.
  for (const reject of ["context.envelope.reject-signature-tamper", "context.envelope.reject-scope-digest",
    "context.envelope.reject-duplicate-identity", "context.envelope.reject-credential",
    "context.envelope.reject-camel-private-key", "context.envelope.reject-extension-structural-credential-key",
    "context.envelope.reject-identity-revision", "context.envelope.reject-numericdate-overflow"]) {
    const item = contextVector(reject);
    const material = new VerifiedContextMaterial({
      trustBundle: frozen.trust.bundle,
      effectiveAction: item.input.effective_action,
      resourceDescriptor: item.input.resource_descriptor,
      declaredFields: item.input.declared_fields,
      policyRevision: "12",
      trustRevision: "13",
      expectedResourceInstanceDigest: item.input.expected_resource_instance_digest,
    });
    const rejectFactory = new ContextFactory({ config: h.config, signingKey: h.signingKey, materialSource: new StaticMaterialSource(material) });
    expectContractError(() => rejectFactory.verify(item.input.jws, new ContextVerifyExpectation({
      material,
      expectedIssuer: item.input.expected_issuer,
      expectedWorkloadId: item.input.expected_workload_id,
      expectedAudience: item.input.expected_audience,
      effectiveNow: new Date(item.input.effective_now),
    })), item.expected.error_code);
  }
});

test("ContextFactory.verify rejects envelope, trust and assertion-reference violations", async () => {
  const h = harness();
  const identity = await actorIdentity(h);
  const { scope, binding } = contextScopeFixture(h.material);
  const envelope = await h.factory.create(identity, identity.actorContext, scope, binding, createOptions(h.clock));
  const payload = decodeJwsPayload(envelope);
  const verify = (jws, overrides = {}) => h.factory.verify(jws, verifyExpectation(h.material, overrides));
  const bad = (jws, code, overrides) => expectContractError(() => verify(jws, overrides ?? {}), code);

  bad(envelope, "unauthenticated", { expectedIssuer: "https://other.example.test" });
  bad(envelope, "unauthenticated", { expectedWorkloadId: "other_workload" });
  bad(envelope, "unauthenticated", { expectedAudience: "https://other.example.test" });
  bad(envelope, "unauthenticated", { effectiveNow: new Date("2026-01-01T00:00:09.000Z") });
  bad(envelope, "unauthenticated", { effectiveNow: new Date(TEST_NOW.getTime() + 30_000) });
  bad(envelope, "forbidden", { effectiveNow: new Date(TEST_NOW.getTime() + 20_000) });
  bad(envelope, "snapshot_stale", { effectiveNow: new Date("2026-01-01T01:00:00.000Z") });

  const parts = envelope.split(".");
  bad(`${parts[0]}.${parts[1]}.${parts[2][0] === "A" ? "B" : "A"}${parts[2].slice(1)}`, "integrity_error");

  // Non-canonical signed payload (whitespace JSON) still carries a valid signature.
  const header = {
    alg: "EdDSA", contract_version: "1.0", digest_domain: "omni.foundation.context-envelope.v1",
    kid: h.trust.workloadKey.kid, typ: "omni-context-envelope+jws",
  };
  const pretty = jwsEd25519(h.trust.workloadKey.privateKey, header, Buffer.from(JSON.stringify(payload, null, 1), "utf8"));
  bad(pretty, "integrity_error");

  const extraField = structuredClone(payload);
  extraField.scope_digest = "sha256:" + "4".repeat(64);
  bad(resign(h.trust, extraField), "invalid_request");

  const unknownKid = resign(h.trust, payload, { kid: "unknown-kid" });
  bad(unknownKid, "unauthenticated");
  const wrongUsage = jwsEd25519(h.trust.actorKey.privateKey, { ...header, kid: h.trust.actorKey.kid }, canonicalize(payload));
  bad(wrongUsage, "unauthenticated");

  const hopOverflow = structuredClone(payload);
  hopOverflow.hop = 33;
  hopOverflow.parent_envelope_digest = "sha256:" + "1".repeat(64);
  bad(resign(h.trust, hopOverflow), "invalid_request");

  // Crafted END_USER envelopes for assertion reference and D2 invariants.
  const endUserExecution = structuredClone(identity.actorContext.execution);
  const makeEndUserEnvelope = (actorContext, assertionDigest) => {
    const candidate = structuredClone(payload);
    candidate.actor = actorContext;
    candidate.assertion_digest = assertionDigest;
    candidate.identity_revision = actorContext.execution.identity_revision;
    return resign(h.trust, candidate);
  };
  const withNullReference = actorContextFor(identity.principal, { ...endUserExecution, assertion_reference: null });
  bad(makeEndUserEnvelope(withNullReference, null), "integrity_error");
  const unknownThumbprintReference = {
    actor_issuer: ACTOR_ISSUER,
    actor_issuer_key_thumbprint: "A".repeat(43),
    assertion_digest: endUserExecution.assertion_reference.assertion_digest,
  };
  const unknownReference = actorContextFor(identity.principal, { ...endUserExecution, assertion_reference: unknownThumbprintReference });
  bad(makeEndUserEnvelope(unknownReference, unknownThumbprintReference.assertion_digest), "unauthenticated");

  // CALLER_ONLY carrying an assertion reference/digest is an integrity error.
  const caller = await callerOnlyIdentity(h);
  const callerExecution = callerOnlyActorContext(CORE_FIXTURES.principals.caller_only, {
    identityRevision: caller.identityRevision, identityEpoch: caller.identityEpoch,
  });
  const callerReference = actorContextFor(callerExecution.principal, {
    ...callerExecution.execution,
    assertion_reference: endUserExecution.assertion_reference,
  });
  const callerPayload = structuredClone(payload);
  callerPayload.actor = callerReference;
  callerPayload.assertion_digest = endUserExecution.assertion_reference.assertion_digest;
  callerPayload.identity_revision = caller.identityRevision;
  bad(resign(h.trust, callerPayload), "integrity_error");

  // Forged parent contexts are rejected by the frozen continuation provenance.
  const forgedParent = { ...h.factory.verify(envelope, verifyExpectation(h.material)) };
  const continuationPayload = structuredClone(payload);
  continuationPayload.hop = 1;
  continuationPayload.parent_envelope_digest = rawEnvelopeDigest(envelope);
  continuationPayload.jti = "jti_" + "9".repeat(32);
  const continuation = resign(h.trust, continuationPayload);
  bad(continuation, "invalid_request", { parentContext: forgedParent });
});

test("ContextFactory.attenuate performs mechanical narrowing across hops and supports DataScope AND narrowing", async () => {
  const h = harness();
  const identity = await actorIdentity(h);
  const { scope, binding, scopeOptions } = contextScopeFixture(h.material);
  const parent = await h.factory.create(identity, identity.actorContext, scope, binding, createOptions(h.clock, {
    audience: [WORKLOAD_AUDIENCE, WORKLOAD_NEXT_AUDIENCE],
    ttl: 30,
    extensions: { "acme.trace": { hop: "zero" } },
  }));
  const parentCtx = h.factory.verify(parent, verifyExpectation(h.material));

  const childScope = attenuableChildScope(scope, h.material);
  const childBinding = {
    ...binding,
    uri: "https://api.example.test/v1/documents/next",
    body_digest: "sha256:" + "6".repeat(64),
  };
  const child = await h.factory.attenuate(parentCtx, { authorizationScope: childScope }, childBinding, createOptions(h.clock, {
    audience: WORKLOAD_NEXT_AUDIENCE,
    ttl: 20,
  }));
  const childPayload = decodeJwsPayload(child);
  assert.equal(childPayload.hop, 1);
  assert.equal(childPayload.parent_envelope_digest, rawEnvelopeDigest(parent));
  assert.notEqual(childPayload.jti, parentCtx.payload.jti);
  assert.equal(childPayload.aud, WORKLOAD_NEXT_AUDIENCE);
  assert.equal(childPayload.exp, Math.floor(TEST_NOW.getTime() / 1000) + 20);
  assert.equal(childPayload.not_after, "2026-01-01T00:00:15.000Z");
  assert.deepEqual(childPayload.extensions, { "acme.trace": { hop: "zero" } });
  assert.equal(childPayload.assertion_digest, identity.assertionReference.assertion_digest);
  assert.deepEqual(childPayload.actor, parentCtx.payload.actor);
  assert.equal(childPayload.authorization_scope.parent_scope_digest, authorizationScopeDigest(scope, scopeOptions));
  const childVerified = h.factory.verify(child, verifyExpectation(h.material, {
    expectedAudience: WORKLOAD_NEXT_AUDIENCE,
    parentContext: parentCtx,
  }));
  assert.equal(childVerified.scope.digest, authorizationScopeDigest(childScope, scopeOptions));

  // Second hop keeps narrowing.
  const grandScope = attenuableChildScope(childScope, h.material, { not_after: "2026-01-01T00:00:12.000Z" });
  const grandBinding = { ...childBinding, method: "POST" };
  const grand = await h.factory.attenuate(childVerified, { authorizationScope: grandScope }, grandBinding, createOptions(h.clock, {
    audience: WORKLOAD_NEXT_AUDIENCE,
    ttl: 10,
  }));
  assert.equal(decodeJwsPayload(grand).hop, 2);
  assert.equal(decodeJwsPayload(grand).parent_envelope_digest, rawEnvelopeDigest(child));
  h.factory.verify(grand, verifyExpectation(h.material, {
    expectedAudience: WORKLOAD_NEXT_AUDIENCE,
    parentContext: childVerified,
  }));

  // DataScope §5.1.2 attenuation: AND[canonical parent, extra] is accepted.
  const parentDataScope = dataScope(TENANT_A);
  const parentScopeWithData = { ...scope, data_scope: parentDataScope, data_scope_digest: parentDataScope.scope_digest };
  const parentWithData = await h.factory.create(identity, identity.actorContext, parentScopeWithData, binding, createOptions(h.clock, {
    audience: [WORKLOAD_AUDIENCE, WORKLOAD_NEXT_AUDIENCE],
  }));
  const parentWithDataCtx = h.factory.verify(parentWithData, verifyExpectation(h.material));
  const childDataScope = dataScope({ op: "AND", args: orderExpressions([TENANT_A, CALLER_A]) });
  const childWithData = attenuableChildScope(parentScopeWithData, h.material, {
    data_scope: childDataScope,
    data_scope_digest: childDataScope.scope_digest,
  });
  const narrowed = await h.factory.attenuate(parentWithDataCtx, { authorizationScope: childWithData }, childBinding, createOptions(h.clock, {
    audience: WORKLOAD_NEXT_AUDIENCE,
    ttl: 20,
  }));
  const narrowedVerified = h.factory.verify(narrowed, verifyExpectation(h.material, {
    expectedAudience: WORKLOAD_NEXT_AUDIENCE,
    parentContext: parentWithDataCtx,
  }));
  assert.deepEqual(narrowedVerified.payload.authorization_scope.data_scope, childDataScope);

  // DataScope attenuation rejects OR wrapping, negation, widening and malformed AND roots.
  const TENANT_B = { op: "EQ", args: [{ kind: "ATTR", source: "TENANT", name: "tenant_id" }, { kind: "LITERAL", type: "STRING", value: "tenant-b" }] };
  const rejectedDataScopes = [
    dataScope({ op: "OR", args: orderExpressions([TENANT_A, CALLER_A]) }),
    dataScope({ op: "AND", args: orderExpressions([TENANT_A, { op: "NOT", args: [TENANT_A] }]) }),
    dataScope({ op: "AND", args: [TENANT_A, CALLER_A] }),
    dataScope({ op: "AND", args: orderExpressions([TENANT_A, CALLER_A, CALLER_A]) }),
    dataScope({ op: "AND", args: orderExpressions([TENANT_A, TENANT_A]) }),
    dataScope({ op: "AND", args: orderExpressions([TENANT_B, CALLER_A]) }),
  ];
  for (const badScope of rejectedDataScopes) {
    const badChild = attenuableChildScope(parentScopeWithData, h.material, {
      data_scope: badScope,
      data_scope_digest: badScope.scope_digest,
    });
    const before = h.keyProvider.signCalls.length;
    await expectContractErrorAsync(() => h.factory.attenuate(parentWithDataCtx, { authorizationScope: badChild }, childBinding, createOptions(h.clock, {
      audience: WORKLOAD_NEXT_AUDIENCE,
      ttl: 20,
    })), "invalid_request");
    assert.equal(h.keyProvider.signCalls.length, before);
  }
  const dropDataScope = attenuableChildScope(parentScopeWithData, h.material, { data_scope: null, data_scope_digest: null });
  await expectContractErrorAsync(() => h.factory.attenuate(parentWithDataCtx, { authorizationScope: dropDataScope }, childBinding, createOptions(h.clock, {
    audience: WORKLOAD_NEXT_AUDIENCE, ttl: 20,
  })), "invalid_request");

  // Field projection subset and freshness/approval/deadline rules.
  const projectionDigest = fieldProjectionDigest({ fields: ["title"] });
  const parentWithProjection = { ...scope, field_projection: { fields: ["title"] }, field_projection_digest: projectionDigest };
  const projectionParent = await h.factory.create(identity, identity.actorContext, parentWithProjection, binding, createOptions(h.clock, {
    audience: [WORKLOAD_AUDIENCE, WORKLOAD_NEXT_AUDIENCE],
  }));
  const projectionParentCtx = h.factory.verify(projectionParent, verifyExpectation(h.material));
  const emptyProjection = { fields: [] };
  const subsetChild = attenuableChildScope(parentWithProjection, h.material, {
    field_projection: emptyProjection,
    field_projection_digest: fieldProjectionDigest(emptyProjection),
  });
  const subsetEnvelope = await h.factory.attenuate(projectionParentCtx, { authorizationScope: subsetChild }, childBinding, createOptions(h.clock, {
    audience: WORKLOAD_NEXT_AUDIENCE, ttl: 20,
  }));
  assert.deepEqual(decodeJwsPayload(subsetEnvelope).authorization_scope.field_projection, emptyProjection);
  const widenedProjection = { fields: ["title", "owner_id"] };
  const widenedChild = attenuableChildScope(parentWithProjection, h.material, {
    field_projection: widenedProjection,
    field_projection_digest: fieldProjectionDigest(widenedProjection),
  });
  await expectContractErrorAsync(() => h.factory.attenuate(projectionParentCtx, { authorizationScope: widenedChild }, childBinding, createOptions(h.clock, {
    audience: WORKLOAD_NEXT_AUDIENCE, ttl: 20,
  })), "invalid_request");
});

test("ContextFactory.attenuate rejects widening, expiry, audience and extension violations", async () => {
  const h = harness();
  const identity = await actorIdentity(h);
  const { scope, binding, scopeOptions } = contextScopeFixture(h.material);
  const parent = await h.factory.create(identity, identity.actorContext, scope, binding, createOptions(h.clock, {
    audience: [WORKLOAD_AUDIENCE, WORKLOAD_NEXT_AUDIENCE],
    ttl: 30,
    extensions: { "acme.trace": { hop: "zero" } },
  }));
  const parentCtx = h.factory.verify(parent, verifyExpectation(h.material));
  const childBinding = { ...binding, uri: "https://api.example.test/v1/documents/next" };
  const childScope = attenuableChildScope(scope, h.material);
  const attenuate = (reduction, bd, opts = {}, ctx = parentCtx) => h.factory.attenuate(
    ctx,
    reduction,
    bd,
    createOptions(h.clock, { audience: WORKLOAD_NEXT_AUDIENCE, ttl: 20, ...opts }),
  );

  await expectContractErrorAsync(() => attenuate({ authorizationScope: { ...childScope, action: "urn:omni:action:other:read" } }, childBinding), "invalid_request");
  await expectContractErrorAsync(() => attenuate({ authorizationScope: { ...childScope, operation_digest: "sha256:" + "7".repeat(64) } }, childBinding), "invalid_request");
  await expectContractErrorAsync(() => attenuate({ authorizationScope: { ...childScope, request_payload_digest: "sha256:" + "7".repeat(64) } }, childBinding), "invalid_request");
  await expectContractErrorAsync(() => attenuate({ authorizationScope: { ...childScope, resource_attribute_digest: "sha256:" + "7".repeat(64) } }, childBinding), "invalid_request");
  await expectContractErrorAsync(() => attenuate({ authorizationScope: { ...childScope, effective_freshness_class: "PUBLIC_NONSECURITY" } }, childBinding), "invalid_request");
  await expectContractErrorAsync(() => attenuate({ authorizationScope: { ...childScope, not_after: "2026-01-01T00:00:35.000Z" } }, childBinding), "invalid_request");
  await expectContractErrorAsync(() => attenuate({ authorizationScope: { ...childScope, parent_scope_digest: "sha256:" + "8".repeat(64) } }, childBinding), "integrity_error");
  await expectContractErrorAsync(() => attenuate({ authorizationScope: { ...childScope, parent_scope_digest: null } }, childBinding), "integrity_error");
  await expectContractErrorAsync(() => attenuate({ authorizationScope: childScope }, { ...childBinding, operation_digest: "sha256:" + "7".repeat(64) }), "context_mismatch");
  await expectContractErrorAsync(() => attenuate({ authorizationScope: childScope }, childBinding, { audience: "https://other.example.test" }), "forbidden");
  await expectContractErrorAsync(() => attenuate({ authorizationScope: childScope }, childBinding, { ttl: 31 }), "forbidden");
  await expectContractErrorAsync(() => attenuate({ authorizationScope: childScope }, childBinding, { ttl: 0 }), "invalid_request");
  await expectContractErrorAsync(() => attenuate({ authorizationScope: childScope }, childBinding, { notAfter: "2026-01-01T00:00:10.000Z" }), "invalid_request");
  await expectContractErrorAsync(() => attenuate({ authorizationScope: childScope }, childBinding, { ttl: 30, notAfter: "2026-01-01T00:00:35.000Z" }), "forbidden");
  await expectContractErrorAsync(() => attenuate({ authorizationScope: childScope }, childBinding, { extensions: { "acme.new": 1 } }), "forbidden");
  await expectContractErrorAsync(() => attenuate({ authorizationScope: childScope }, childBinding, { extensions: { "acme.trace": { hop: "one" } } }), "forbidden");
  await expectContractErrorAsync(() => attenuate({ authorizationScope: childScope, extra: true }, childBinding), "invalid_request");
  await expectContractErrorAsync(() => attenuate(["not-object"], childBinding), "invalid_request");
  await expectContractErrorAsync(() => attenuate({ authorizationScope: childScope }, childBinding, {}, { ...parentCtx }), "invalid_request");
  // Approval required cannot be removed.
  const approvalScope = { ...scope, approval_required: true };
  const approvalParent = await h.factory.create(identity, identity.actorContext, approvalScope, binding, createOptions(h.clock, {
    audience: [WORKLOAD_AUDIENCE, WORKLOAD_NEXT_AUDIENCE],
  }));
  const approvalCtx = h.factory.verify(approvalParent, verifyExpectation(h.material));
  const removal = attenuableChildScope(approvalScope, h.material, { approval_required: false });
  await expectContractErrorAsync(() => attenuate({ authorizationScope: removal }, childBinding, {}, approvalCtx), "invalid_request");

  // Parent expiry and not_after boundaries at the injected clock.
  h.clock.wall = new Date(TEST_NOW.getTime() + 20_000);
  await expectContractErrorAsync(() => attenuate({ authorizationScope: childScope }, childBinding), "forbidden");
  h.clock.wall = new Date(TEST_NOW.getTime() + 30_000);
  await expectContractErrorAsync(() => attenuate({ authorizationScope: childScope }, childBinding), "unauthenticated");
  h.clock.wall = new Date(TEST_NOW.getTime());
  const kept = await attenuate({ authorizationScope: childScope }, childBinding);
  const keptPayload = decodeJwsPayload(kept);
  assert.deepEqual(keptPayload.extensions, { "acme.trace": { hop: "zero" } });
});

test("ContextFactory continuation rejects actor replacement, session change and delegation depth increase", async () => {
  const h = harness();
  const identity = await actorIdentity(h);
  const { scope, binding } = contextScopeFixture(h.material);
  const parent = await h.factory.create(identity, identity.actorContext, scope, binding, createOptions(h.clock, {
    audience: [WORKLOAD_AUDIENCE, WORKLOAD_NEXT_AUDIENCE],
  }));
  const parentCtx = h.factory.verify(parent, verifyExpectation(h.material));
  const basePayload = decodeJwsPayload(parent);
  const verifyChild = (payload) => h.factory.verify(resign(h.trust, payload), verifyExpectation(h.material, {
    expectedAudience: WORKLOAD_NEXT_AUDIENCE,
    parentContext: parentCtx,
  }));
  const makeChild = (mutator) => {
    const child = structuredClone(basePayload);
    child.hop = 1;
    child.parent_envelope_digest = rawEnvelopeDigest(parent);
    child.jti = "jti_" + "a".repeat(32);
    child.not_after = "2026-01-01T00:00:15.000Z";
    child.aud = WORKLOAD_NEXT_AUDIENCE;
    child.authorization_scope = attenuableChildScope(scope, h.material);
    mutator(child);
    return child;
  };

  // Hop boundaries and parent digest.
  expectContractError(() => verifyChild(makeChild((child) => { child.hop = 2; })), "invalid_request");
  expectContractError(() => verifyChild(makeChild((child) => { child.hop = 0; child.parent_envelope_digest = null; })), "invalid_request");
  expectContractError(() => verifyChild(makeChild((child) => { child.parent_envelope_digest = "sha256:" + "b".repeat(64); })), "integrity_error");
  expectContractError(() => verifyChild(makeChild((child) => { child.exp = basePayload.exp + 1; })), "forbidden");
  expectContractError(() => verifyChild(makeChild((child) => { child.aud = [WORKLOAD_NEXT_AUDIENCE, "https://other.example.test"]; })), "forbidden");

  // Principal replacement with an internally consistent actor context.
  const execution = identity.actorContext.execution;
  const otherPrincipal = { ...identity.principal, caller_id: "caller-other" };
  const otherActor = actorContextFor(otherPrincipal, execution);
  expectContractError(() => verifyChild(makeChild((child) => { child.actor = otherActor; })), "forbidden");

  // Session change.
  const changedSession = actorContextFor(identity.principal, {
    ...execution,
    session: { ...execution.session, session_revision: "8" },
  });
  expectContractError(() => verifyChild(makeChild((child) => { child.actor = changedSession; })), "forbidden");

  // Assertion reference replacement.
  const otherReference = { ...execution.assertion_reference, assertion_digest: "sha256:" + "c".repeat(64) };
  const changedReference = actorContextFor(identity.principal, { ...execution, assertion_reference: otherReference });
  expectContractError(() => verifyChild(makeChild((child) => {
    child.actor = changedReference;
    child.assertion_digest = otherReference.assertion_digest;
  })), "forbidden");

  // Delegation remaining_depth may only decrease.
  const delegation = {
    root_delegation_id: "delegation-root",
    leaf_delegation_id: "delegation-root",
    leaf_grant_digest: "sha256:" + "d".repeat(64),
    remaining_depth: 2,
    chain_digest: "sha256:" + "e".repeat(64),
    chain_refs: [{ delegation_id: "delegation-root", delegation_revision: "1", state: "ACTIVE" }],
  };
  const delegationExecution = { ...execution, delegation };
  const delegationParent = await h.factory.create(identity, actorContextFor(identity.principal, delegationExecution), scope, binding, createOptions(h.clock, {
    audience: [WORKLOAD_AUDIENCE, WORKLOAD_NEXT_AUDIENCE],
  }));
  const delegationCtx = h.factory.verify(delegationParent, verifyExpectation(h.material));
  const delegationPayload = decodeJwsPayload(delegationParent);
  const delegationChild = (depth) => {
    const child = structuredClone(delegationPayload);
    child.hop = 1;
    child.parent_envelope_digest = rawEnvelopeDigest(delegationParent);
    child.jti = "jti_" + "f".repeat(32);
    child.not_after = "2026-01-01T00:00:15.000Z";
    child.aud = WORKLOAD_NEXT_AUDIENCE;
    child.authorization_scope = attenuableChildScope(scope, h.material);
    child.actor = actorContextFor(identity.principal, {
      ...delegationExecution,
      delegation: { ...delegation, remaining_depth: depth },
    });
    return child;
  };
  const verifyDelegationChild = (child) => h.factory.verify(resign(h.trust, child), verifyExpectation(h.material, {
    expectedAudience: WORKLOAD_NEXT_AUDIENCE,
    parentContext: delegationCtx,
  }));
  expectContractError(() => verifyDelegationChild(delegationChild(3)), "forbidden");
  const reduced = verifyDelegationChild(delegationChild(1));
  assert.equal(reduced.actor.value.execution.delegation.remaining_depth, 1);
});

test("ContextFactory rejects a first-hop scope that exceeds declared fields and instance mismatches", async () => {
  const h = harness();
  const identity = await actorIdentity(h);
  const { scope, binding } = contextScopeFixture(h.material);
  const call = (sc, material = h.material) => {
    const source = new StaticMaterialSource(material);
    const factory = new ContextFactory({ config: h.config, signingKey: h.signingKey, materialSource: source });
    return factory.create(identity, identity.actorContext, sc, binding, createOptions(h.clock));
  };
  await expectContractErrorAsync(() => call({ ...scope, resource: { ...scope.resource, resource_type: "urn:omni:resource:other:item" } }), "invalid_request");
  await expectContractErrorAsync(() => call({
    ...scope,
    field_projection: { fields: ["undeclared_field"] },
    field_projection_digest: fieldProjectionDigest({ fields: ["undeclared_field"] }),
  }), "invalid_request");
  await expectContractErrorAsync(() => call({
    ...scope,
    resource: { resource_type: scope.resource.resource_type, selector: { kind: "COLLECTION", resource_instance_digest: null } },
  }), "context_mismatch");

  // COLLECTION parent -> INSTANCE child is rejected with no independent instance facts.
  const noInstanceMaterial = materialFromTrust(h.trust, { expectedResourceInstanceDigest: null });
  const collectionScope = {
    ...scope,
    resource: { resource_type: scope.resource.resource_type, selector: { kind: "COLLECTION", resource_instance_digest: null } },
  };
  const collectionEnvelope = await call(collectionScope, noInstanceMaterial);
  const collectionFactory = new ContextFactory({
    config: h.config, signingKey: h.signingKey, materialSource: new StaticMaterialSource(noInstanceMaterial),
  });
  const collectionCtx = collectionFactory.verify(collectionEnvelope, verifyExpectation(noInstanceMaterial));
  const instanceChild = attenuableChildScope(collectionScope, noInstanceMaterial, {
    resource: { resource_type: scope.resource.resource_type, selector: { kind: "INSTANCE", resource_instance_digest: "sha256:" + "1".repeat(64) } },
  });
  await expectContractErrorAsync(() => collectionFactory.attenuate(
    collectionCtx,
    { authorizationScope: instanceChild },
    { ...binding, uri: "https://api.example.test/v1/documents/next" },
    createOptions(h.clock, { audience: WORKLOAD_NEXT_AUDIENCE, ttl: 20 }),
  ), "invalid_request");
  void ContractError;
});
