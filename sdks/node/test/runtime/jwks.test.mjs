import assert from "node:assert/strict";
import test from "node:test";

import {
  Cancellation,
  ContractError,
  Deadline,
  IdentityVerifier,
  OidcCredential,
  OidcIdentityExpectation,
  OidcTrustConfig,
} from "../../dist/index.js";
import {
  CORE_FIXTURES,
  OIDC_FIXTURE,
  TEST_NOW,
  LoopbackJwksFetcher,
  LoopbackJwksServer,
  StaticJwksFetcher,
  StaticMappingSource,
  b64url,
  expectContractError,
  expectContractErrorAsync,
  mappingFromPrincipal,
  rsa2048Key,
  signRs256Jwt,
} from "../fs02-support.mjs";

const ISSUER = OIDC_FIXTURE.issuer;
const JWKS_URL = OIDC_FIXTURE.jwks_url;
const AUDIENCE = OIDC_FIXTURE.audience;
const NOW_SECONDS = Math.floor(TEST_NOW.getTime() / 1000);

function options(startMono = 10_000_000_000n) {
  return {
    deadline: new Deadline(startMono + 60_000_000_000n),
    cancellation: new Cancellation(),
  };
}

function trustConfig(overrides = {}) {
  return new OidcTrustConfig({
    issuer: ISSUER,
    allowedAudiences: [AUDIENCE],
    allowedClientIds: [OIDC_FIXTURE.client_id],
    jwksUrl: JWKS_URL,
    ...overrides,
  });
}

function jwksResponse(jwks, finalUrl = JWKS_URL, extra = {}) {
  return {
    status: 200,
    contentType: "application/json",
    body: new TextEncoder().encode(JSON.stringify(jwks)),
    finalUrl,
    ...extra,
  };
}

function baseClaims(overrides = {}) {
  return {
    iss: ISSUER,
    sub: "subject-alice",
    aud: [AUDIENCE],
    azp: OIDC_FIXTURE.client_id,
    typ: "Bearer",
    iat: NOW_SECONDS - 10,
    nbf: NOW_SECONDS - 10,
    exp: NOW_SECONDS + 50,
    ...overrides,
  };
}

function tokenFor(key, claims = baseClaims(), header = {}) {
  return signRs256Jwt(key, claims, header);
}

function oidcVerifier({ config = trustConfig(), response, keys = [] } = {}) {
  const fetcher = new StaticJwksFetcher(response);
  const mapping = new StaticMappingSource(mappingFromPrincipal(CORE_FIXTURES.principals.caller_only));
  const verifier = new IdentityVerifier({ oidcTrust: [config], jwksFetcher: fetcher });
  const expectation = new OidcIdentityExpectation({
    issuer: config.issuer,
    audience: AUDIENCE,
    tenantId: OIDC_FIXTURE.tenant_id,
    expectedActorKind: "CALLER_ONLY",
    effectiveNow: TEST_NOW,
    mappingSource: mapping,
  });
  return { fetcher, mapping, verifier, expectation, keys };
}

function expectInvalidConfig(build) {
  try {
    build();
  } catch (error) {
    assert.ok(error instanceof ContractError, `expected ContractError, got ${error}`);
    assert.equal(error.error_code, "invalid_configuration");
    return;
  }
  assert.fail("expected invalid_configuration");
}

test("OidcTrustConfig applies T07-aligned defaults and validates bounds", () => {
  const config = trustConfig();
  assert.equal(config.timeoutSeconds, 5);
  assert.equal(config.cacheTtlSeconds, 300);
  assert.equal(config.refreshCooldownSeconds, 5);
  assert.equal(config.maxUnknownKidRefreshes, 3);
  assert.equal(config.refreshWindowSeconds, 60);
  assert.equal(config.maxClockSkewSeconds, 30);
  assert.equal(config.maxTokenBytes, 16384);
  assert.equal(config.maxJwksBytes, 1048576);
  assert.equal(config.maxKeys, 128);
  assert.deepEqual([...config.allowedAlgorithms], ["RS256"]);
  assert.equal(Object.isFrozen(config), true);

  const loopback = "http://127.0.0.1:8080/realms/test";
  expectInvalidConfig(() => new OidcTrustConfig({ issuer: loopback, allowedAudiences: [AUDIENCE], jwksUrl: `${loopback}/jwks` }));
  const testConfig = new OidcTrustConfig({ issuer: loopback, allowedAudiences: [AUDIENCE], jwksUrl: `${loopback}/jwks`, forTestsOnly: true });
  assert.equal(testConfig.forTestsOnly, true);

  expectInvalidConfig(() => new OidcTrustConfig({ issuer: "http://issuer.example.test/realms/x", allowedAudiences: [AUDIENCE], jwksUrl: "http://issuer.example.test/realms/x/jwks" }));
  expectInvalidConfig(() => trustConfig({ issuer: `${ISSUER}/` }));
  expectInvalidConfig(() => trustConfig({ issuer: "https://user:pass@issuer.example.test/realms/x", jwksUrl: "https://issuer.example.test/realms/x/jwks" }));
  expectInvalidConfig(() => trustConfig({ issuer: `${ISSUER}?a=1` }));
  expectInvalidConfig(() => trustConfig({ issuer: `${ISSUER}#frag` }));
  expectInvalidConfig(() => trustConfig({ jwksUrl: "https://other.example.test/jwks" }));
  expectInvalidConfig(() => trustConfig({ allowedAlgorithms: ["RS384"] }));
  expectInvalidConfig(() => trustConfig({ allowedAlgorithms: ["RS256", "RS256"] }));
  expectInvalidConfig(() => trustConfig({ allowedAudiences: [] }));
  expectInvalidConfig(() => trustConfig({ allowedAudiences: [AUDIENCE, AUDIENCE] }));
  expectInvalidConfig(() => trustConfig({ allowedAudiences: Array.from({ length: 65 }, (_, index) => `aud-${index}`) }));
  expectInvalidConfig(() => trustConfig({ allowedClientIds: ["Bad Client"] }));
  expectInvalidConfig(() => trustConfig({ allowedClientIds: [OIDC_FIXTURE.client_id, OIDC_FIXTURE.client_id] }));
  expectInvalidConfig(() => trustConfig({ timeoutSeconds: 0.4 }));
  expectInvalidConfig(() => trustConfig({ timeoutSeconds: 31 }));
  expectInvalidConfig(() => trustConfig({ cacheTtlSeconds: 0 }));
  expectInvalidConfig(() => trustConfig({ cacheTtlSeconds: 3601 }));
  expectInvalidConfig(() => trustConfig({ refreshCooldownSeconds: 0 }));
  expectInvalidConfig(() => trustConfig({ refreshCooldownSeconds: 61 }));
  expectInvalidConfig(() => trustConfig({ maxUnknownKidRefreshes: 0 }));
  expectInvalidConfig(() => trustConfig({ maxUnknownKidRefreshes: 6 }));
  expectInvalidConfig(() => trustConfig({ refreshWindowSeconds: 0 }));
  expectInvalidConfig(() => trustConfig({ refreshWindowSeconds: 3601 }));
  expectInvalidConfig(() => trustConfig({ maxClockSkewSeconds: -1 }));
  expectInvalidConfig(() => trustConfig({ maxClockSkewSeconds: 121 }));
  expectInvalidConfig(() => trustConfig({ maxTokenBytes: 255 }));
  expectInvalidConfig(() => trustConfig({ maxTokenBytes: 65_537 }));
  expectInvalidConfig(() => trustConfig({ maxJwksBytes: 1023 }));
  expectInvalidConfig(() => trustConfig({ maxJwksBytes: 4_194_305 }));
  expectInvalidConfig(() => trustConfig({ maxKeys: 0 }));
  expectInvalidConfig(() => trustConfig({ maxKeys: 513 }));
  expectInvalidConfig(() => trustConfig({ unexpected: true }));
  expectInvalidConfig(() => new OidcTrustConfig({ issuer: ISSUER, allowedAudiences: [AUDIENCE], jwksUrl: "" }));
  expectInvalidConfig(() => new OidcTrustConfig({ issuer: "https://issuer.example.test", allowedAudiences: [AUDIENCE], jwksUrl: "https://issuer.example.test/jwks" }));
});

test("IdentityVerifier constructor validates OIDC configuration and mapping source", () => {
  const fetcher = new StaticJwksFetcher(jwksResponse(OIDC_FIXTURE.jwks));
  expectInvalidConfig(() => new IdentityVerifier({ oidcTrust: [trustConfig()] }));
  expectInvalidConfig(() => new IdentityVerifier({ oidcTrust: "config", jwksFetcher: fetcher }));
  expectInvalidConfig(() => new IdentityVerifier({ oidcTrust: [trustConfig(), trustConfig()], jwksFetcher: fetcher }));
  expectInvalidConfig(() => new IdentityVerifier({ oidcTrust: [trustConfig()], jwksFetcher: {}, extra: 1 }));
  const actorOnly = new IdentityVerifier({});
  assert.ok(actorOnly instanceof IdentityVerifier);
  expectInvalidConfig(() => {
    const mapping = mappingFromPrincipal(CORE_FIXTURES.principals.caller_only);
    void mapping;
    return new OidcIdentityExpectation({
      issuer: ISSUER,
      audience: AUDIENCE,
      tenantId: OIDC_FIXTURE.tenant_id,
      expectedActorKind: "CALLER_ONLY",
      effectiveNow: TEST_NOW,
    });
  });
});

test("offline RS256 JWKS/JWT fixture verifies with the real public key and pinned digests", async () => {
  const { fetcher, mapping, verifier, expectation } = oidcVerifier({ response: jwksResponse(OIDC_FIXTURE.jwks) });
  const credential = OidcCredential.fromString(OIDC_FIXTURE.jwt);
  assert.equal(credential.toString(), "OidcCredential([redacted])");
  assert.equal(String(credential), "OidcCredential([redacted])");
  assert.equal(credential.byteLength, Buffer.byteLength(OIDC_FIXTURE.jwt));
  assert.ok(!credential.toString().includes(OIDC_FIXTURE.jwt.slice(0, 20)));
  const identity = await verifier.verify(credential, expectation, options());
  assert.equal(identity.actorKind, "CALLER_ONLY");
  assert.equal(identity.method, "OAUTH_CLIENT");
  assert.equal(identity.principalDigest, CORE_FIXTURES.principals.caller_only_digest);
  assert.equal(identity.externalSubjectDigest, OIDC_FIXTURE.expected.subject_digest);
  assert.equal(identity.keyThumbprint, OIDC_FIXTURE.expected.key_thumbprint);
  assert.equal(identity.verifiedKid, OIDC_FIXTURE.kid);
  assert.equal(identity.issuer, ISSUER);
  assert.equal(identity.expiresAt.toISOString(), OIDC_FIXTURE.expected.expires_at);
  assert.equal(identity.identityRevision, "11");
  assert.equal(identity.identityEpoch, "2");
  assert.equal(identity.execution, null);
  assert.equal(identity.actorContext, null);
  assert.equal(identity.assertionReference, null);
  assert.equal(identity.assertionDigest, null);
  assert.equal(identity.executionContextDigest, null);
  assert.equal(fetcher.calls.length, 1);
  assert.equal(mapping.calls.length, 1);
  assert.deepEqual(
    Object.keys(mapping.calls[0].verifiedExternal).sort(),
    ["audiences", "clientId", "expiresAt", "issuedAt", "issuer", "keyThumbprint", "notBefore", "subjectDigest"],
  );
  assert.ok(!JSON.stringify(mapping.calls[0].verifiedExternal).includes("realm-admin"));
  assert.ok(!("groups" in mapping.calls[0].verifiedExternal));
  const text = JSON.stringify(identity);
  assert.ok(!text.includes(OIDC_FIXTURE.jwt));
  assert.ok(!text.includes("realm-admin"));
  assert.ok(!text.includes("subject-alice"));

  // Same real token without role/group claims yields the same principal/execution facts.
  const runtimeKey = rsa2048Key(OIDC_FIXTURE.kid);
  const runtimeJwks = { keys: [{ kty: "RSA", kid: runtimeKey.kid, use: "sig", alg: "RS256", n: runtimeKey.publicJwk.n, e: runtimeKey.publicJwk.e }] };
  const withoutRoles = {
    iss: ISSUER, sub: "subject-alice", aud: [AUDIENCE], azp: OIDC_FIXTURE.client_id, typ: "Bearer",
    iat: NOW_SECONDS - 10, nbf: NOW_SECONDS - 10, exp: NOW_SECONDS + 50,
  };
  const withRoles = { ...withoutRoles, groups: ["ops"], realm_access: { roles: ["super-admin"] }, resource_access: { app: { roles: ["x"] } } };
  const plain = oidcVerifier({ config: trustConfig({ allowedClientIds: null }), response: jwksResponse(runtimeJwks) });
  const roleMapping = new StaticMappingSource(mappingFromPrincipal(CORE_FIXTURES.principals.caller_only));
  const roleVerifier = new IdentityVerifier({ oidcTrust: [trustConfig({ allowedClientIds: null })], jwksFetcher: new StaticJwksFetcher(jwksResponse(runtimeJwks)) });
  const roleExpectation = new OidcIdentityExpectation({
    issuer: ISSUER, audience: AUDIENCE, tenantId: OIDC_FIXTURE.tenant_id,
    expectedActorKind: "CALLER_ONLY", effectiveNow: TEST_NOW, mappingSource: roleMapping,
  });
  const a = await plain.verifier.verify(OidcCredential.fromString(tokenFor(runtimeKey, withoutRoles)), plain.expectation, options());
  const b = await roleVerifier.verify(OidcCredential.fromString(tokenFor(runtimeKey, withRoles)), roleExpectation, options());
  assert.equal(a.principalDigest, b.principalDigest);
  assert.equal(a.externalSubjectDigest, b.externalSubjectDigest);
  assert.equal(a.keyThumbprint, b.keyThumbprint);
  assert.equal(a.method, b.method);
  assert.equal(a.expiresAt.toISOString(), b.expiresAt.toISOString());
  assert.equal(roleMapping.calls[0].verifiedExternal.clientId, OIDC_FIXTURE.client_id);
});

test("OIDC token shape, header and strict JSON failures are invalid_request", async () => {
  const key = rsa2048Key("oidc-key-1");
  const jwks = { keys: [{ kty: "RSA", kid: key.kid, use: "sig", alg: "RS256", n: key.publicJwk.n, e: key.publicJwk.e }] };
  const { verifier, expectation } = oidcVerifier({ response: jwksResponse(jwks) });
  const call = (credential) => verifier.verify(credential, expectation, options());
  const bad = (token) => expectContractErrorAsync(() => call(OidcCredential.fromString(token)), "invalid_request");
  const good = tokenFor(key);

  expectContractError(() => OidcCredential.fromString(123), "invalid_request");
  expectContractErrorAsync(() => verifier.verify(good, expectation, options()), "invalid_request");
  await bad("");
  await bad("not-a-jwt");
  await bad(`${good}.extra`);

  const [headerSegment, payloadSegment, signatureSegment] = good.split(".");
  await bad(`${headerSegment}=.${payloadSegment}.${signatureSegment}`);
  await bad(`AAAAA.${payloadSegment}.${signatureSegment}`);
  await bad(`${headerSegment}.${payloadSegment}.${signatureSegment.slice(0, -1)}=`);

  // Header allowlist and algorithm.
  await bad(tokenFor(key, baseClaims(), { alg: "HS256" }));
  await bad(tokenFor(key, baseClaims(), { alg: "none" }));
  await bad(tokenFor(key, baseClaims(), { alg: "RS384" }));
  await bad(tokenFor(key, baseClaims(), { typ: "at+jwt" }));
  await bad(tokenFor(key, baseClaims(), { jku: "https://evil.example.test/jwks" }));
  await bad(tokenFor(key, baseClaims(), { x5u: "https://evil.example.test/cert" }));
  await bad(tokenFor(key, baseClaims(), { jwk: { kty: "RSA" } }));
  await bad(tokenFor(key, baseClaims(), { crit: ["b64"], b64: true }));
  await bad(tokenFor(key, baseClaims(), { unknown: true }));
  const missingKid = signRs256Jwt({ ...key, kid: undefined }, baseClaims());
  await bad(missingKid);

  // Duplicate JSON keys, BOM and invalid UTF-8 in strict JSON.
  const dupPayload = b64url(Buffer.from(`{"iss":"${ISSUER}","iss":"${ISSUER}","sub":"x"}`, "utf8"));
  const dupHeader = b64url(Buffer.from('{"alg":"RS256","kid":"oidc-key-1","kid":"oidc-key-1"}', "utf8"));
  await bad(`${dupHeader}.${payloadSegment}.${signatureSegment}`);
  await bad(`${headerSegment}.${dupPayload}.${signatureSegment}`);
  const bomPayload = b64url(Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(JSON.stringify(baseClaims()), "utf8")]));
  await bad(`${headerSegment}.${bomPayload}.${signatureSegment}`);
  const badUtf8Payload = b64url(Buffer.from([0xff, 0xfe, 0x7b, 0x7d]));
  await bad(`${headerSegment}.${badUtf8Payload}.${signatureSegment}`);

  // Structured claim shape failures.
  await bad(tokenFor(key, baseClaims({ sub: undefined })));
  await bad(tokenFor(key, baseClaims({ sub: "x".repeat(513) })));
  await bad(tokenFor(key, baseClaims({ typ: undefined })));
  await bad(tokenFor(key, baseClaims({ azp: undefined })));
  await bad(tokenFor(key, baseClaims({ aud: [] })));
  await bad(tokenFor(key, baseClaims({ aud: [AUDIENCE, AUDIENCE] })));
  await bad(tokenFor(key, baseClaims({ aud: 7 })));
  await bad(tokenFor(key, baseClaims({ iat: 0 })));
  await bad(tokenFor(key, baseClaims({ iat: "now" })));
  await bad(tokenFor(key, baseClaims({ exp: 1e999 })));
  await bad(tokenFor(key, baseClaims({ nbf: -1 })));
  await bad(tokenFor(key, baseClaims({ exp: NOW_SECONDS - 10 })));
  await bad(tokenFor(key, baseClaims({ nbf: NOW_SECONDS + 20, exp: NOW_SECONDS + 10 })));
  await bad(tokenFor(key, baseClaims({ nbf: undefined })));
});

test("OIDC signature, audience, issuer and time-window failures are unauthenticated", async () => {
  const key = rsa2048Key("oidc-key-1");
  const jwks = { keys: [{ kty: "RSA", kid: key.kid, use: "sig", alg: "RS256", n: key.publicJwk.n, e: key.publicJwk.e }] };
  const { verifier, expectation } = oidcVerifier({ response: jwksResponse(jwks) });
  const call = (token, exp = expectation) => verifier.verify(OidcCredential.fromString(token), exp, options());
  const unauth = (token, exp) => expectContractErrorAsync(() => call(token, exp), "unauthenticated");

  const good = tokenFor(key);
  const parts = good.split(".");
  const flipped = `${parts[0]}.${parts[1]}.${parts[2][0] === "A" ? "B" : "A"}${parts[2].slice(1)}`;
  await unauth(flipped);
  await unauth(tokenFor(key, baseClaims({ iss: "https://other-issuer.example.test/realms/x" })));
  await unauth(tokenFor(key, baseClaims({ aud: "https://other.example.test" })));
  await unauth(tokenFor(key, baseClaims({ typ: "ID" })));
  await unauth(tokenFor(key, baseClaims({ azp: "Bad Client" })));
  await unauth(tokenFor(key, baseClaims({ azp: "client-other" })));
  await unauth(tokenFor(key, baseClaims({ client_id: "client-other" })));
  await unauth(tokenFor(key, baseClaims({ clientId: "client-other" })));
  await unauth(tokenFor(key, baseClaims({ iat: NOW_SECONDS + 31, nbf: NOW_SECONDS - 10, exp: NOW_SECONDS + 50 })));
  await unauth(tokenFor(key, baseClaims({ nbf: NOW_SECONDS + 31 })));
  await unauth(tokenFor(key, baseClaims({ exp: NOW_SECONDS, iat: NOW_SECONDS - 10 })));

  // Skew equality boundary accepts exactly now + skew.
  const boundary = await call(tokenFor(key, baseClaims({ iat: NOW_SECONDS + 30, nbf: NOW_SECONDS + 30, exp: NOW_SECONDS + 60 })));
  assert.equal(boundary.actorKind, "CALLER_ONLY");

  // R3: an expectation issuer outside the configured allowlist is a caller error.
  const unknownIssuerExpectation = new OidcIdentityExpectation({
    issuer: "https://unconfigured.example.test/realms/x",
    audience: AUDIENCE,
    tenantId: OIDC_FIXTURE.tenant_id,
    expectedActorKind: "CALLER_ONLY",
    effectiveNow: TEST_NOW,
    mappingSource: expectation.mappingSource,
  });
  await expectContractErrorAsync(() => call(good, unknownIssuerExpectation), "invalid_request");
  await expectContractErrorAsync(
    () => call(good, new OidcIdentityExpectation({
      issuer: ISSUER,
      audience: "https://not-allowed.example.test",
      tenantId: OIDC_FIXTURE.tenant_id,
      expectedActorKind: "CALLER_ONLY",
      effectiveNow: TEST_NOW,
      mappingSource: expectation.mappingSource,
    })),
    "unauthenticated",
  );
});

test("token over max_token_bytes is limit_exceeded (R2)", async () => {
  const key = rsa2048Key("oidc-key-1");
  const jwks = { keys: [{ kty: "RSA", kid: key.kid, use: "sig", alg: "RS256", n: key.publicJwk.n, e: key.publicJwk.e }] };
  const compact = tokenFor(key);
  const compactBytes = Buffer.byteLength(compact);
  const oversized = tokenFor(key, baseClaims({ sub: "s".repeat(400) }));
  assert.ok(Buffer.byteLength(oversized) > compactBytes);
  const { verifier, expectation } = oidcVerifier({
    config: trustConfig({ maxTokenBytes: compactBytes }),
    response: jwksResponse(jwks),
  });
  const identity = await verifier.verify(OidcCredential.fromString(compact), expectation, options());
  assert.equal(identity.actorKind, "CALLER_ONLY");
  await expectContractErrorAsync(
    () => verifier.verify(OidcCredential.fromString(oversized), expectation, options()),
    "limit_exceeded",
  );
  const { verifier: smallerVerifier, expectation: smallerExpectation } = oidcVerifier({
    config: trustConfig({ maxTokenBytes: compactBytes - 1 }),
    response: jwksResponse(jwks),
  });
  await expectContractErrorAsync(
    () => smallerVerifier.verify(OidcCredential.fromString(compact), smallerExpectation, options()),
    "limit_exceeded",
  );
});

test("loopback HTTP JWKS endpoint verifies tokens, caches by issuer and isolates issuers", async () => {
  const keyA = rsa2048Key("kid-a");
  const keyB = rsa2048Key("kid-b");
  const serverA = await new LoopbackJwksServer().start();
  const serverB = await new LoopbackJwksServer().start();
  try {
    serverA.document = { keys: [{ kty: "RSA", kid: keyA.kid, use: "sig", alg: "RS256", n: keyA.publicJwk.n, e: keyA.publicJwk.e }] };
    serverB.document = { keys: [{ kty: "RSA", kid: keyB.kid, use: "sig", alg: "RS256", n: keyB.publicJwk.n, e: keyB.publicJwk.e }] };
    const issuerA = `http://127.0.0.1:${new URL(serverA.url).port}/realms/a`;
    const issuerB = `http://127.0.0.1:${new URL(serverB.url).port}/realms/b`;
    const configA = new OidcTrustConfig({ issuer: issuerA, allowedAudiences: [AUDIENCE], allowedClientIds: [OIDC_FIXTURE.client_id], jwksUrl: serverA.url, forTestsOnly: true });
    const configB = new OidcTrustConfig({ issuer: issuerB, allowedAudiences: [AUDIENCE], allowedClientIds: [OIDC_FIXTURE.client_id], jwksUrl: serverB.url, forTestsOnly: true });
    const fetcher = new LoopbackJwksFetcher();
    const mapping = new StaticMappingSource(mappingFromPrincipal(CORE_FIXTURES.principals.caller_only));
    const verifier = new IdentityVerifier({ oidcTrust: [configA, configB], jwksFetcher: fetcher });
    const tokenA = tokenFor(keyA, baseClaims({ iss: issuerA }));
    const tokenB = tokenFor(keyB, baseClaims({ iss: issuerB }));
    const expectA = new OidcIdentityExpectation({ issuer: issuerA, audience: AUDIENCE, tenantId: "tenant-a", expectedActorKind: "CALLER_ONLY", effectiveNow: TEST_NOW, mappingSource: mapping });
    const expectB = new OidcIdentityExpectation({ issuer: issuerB, audience: AUDIENCE, tenantId: "tenant-a", expectedActorKind: "CALLER_ONLY", effectiveNow: TEST_NOW, mappingSource: mapping });
    const a1 = await verifier.verify(OidcCredential.fromString(tokenA), expectA, options());
    const a2 = await verifier.verify(OidcCredential.fromString(tokenA), expectA, options());
    assert.equal(a1.keyThumbprint, a2.keyThumbprint);
    assert.equal(serverA.requests, 1);
    assert.equal(serverB.requests, 0);
    assert.equal(fetcher.fetchCalls, 1);
    const b = await verifier.verify(OidcCredential.fromString(tokenB), expectB, options());
    assert.equal(b.verifiedKid, "kid-b");
    assert.equal(serverA.requests, 1);
    assert.equal(serverB.requests, 1);
    assert.equal(fetcher.fetchCalls, 2);
  } finally {
    await serverA.close();
    await serverB.close();
  }
});

test("JWKS fetch honours cancellation while the fetcher is in flight", async () => {
  const key = rsa2048Key("kid-cancel");
  const jwks = { keys: [{ kty: "RSA", kid: key.kid, use: "sig", alg: "RS256", n: key.publicJwk.n, e: key.publicJwk.e }] };
  const fetcher = new StaticJwksFetcher(jwksResponse(jwks));
  const mapping = new StaticMappingSource(mappingFromPrincipal(CORE_FIXTURES.principals.caller_only));
  const verifier = new IdentityVerifier({ oidcTrust: [trustConfig()], jwksFetcher: fetcher });
  const expectation = new OidcIdentityExpectation({
    issuer: ISSUER, audience: AUDIENCE, tenantId: OIDC_FIXTURE.tenant_id,
    expectedActorKind: "CALLER_ONLY", effectiveNow: TEST_NOW, mappingSource: mapping,
  });
  const cancellation = new Cancellation();
  fetcher.gate = cancellation.wait();
  const pending = verifier.verify(OidcCredential.fromString(tokenFor(key)), expectation, {
    deadline: new Deadline(10_000_000_000n + 60_000_000_000n),
    cancellation,
  });
  await new Promise((resolve) => setImmediate(resolve));
  cancellation.cancel("caller cancelled");
  await expectContractErrorAsync(() => pending, "cancelled");
  assert.equal(fetcher.calls.length, 1);
});

test("JWKS parsing rejects private/weak/duplicate/oversized documents", async () => {
  const key = rsa2048Key("oidc-key-1");
  const goodEntry = { kty: "RSA", kid: key.kid, use: "sig", alg: "RS256", n: key.publicJwk.n, e: key.publicJwk.e };
  const token = tokenFor(key);
  const verifyWith = (response, configOverrides = {}) => {
    const { verifier, expectation } = oidcVerifier({ config: trustConfig(configOverrides), response });
    return verifier.verify(OidcCredential.fromString(token), expectation, options());
  };
  const integrity = (response, configOverrides) => expectContractErrorAsync(() => verifyWith(response, configOverrides), "integrity_error");

  await integrity(jwksResponse({ keys: [{ ...goodEntry, d: "private" }] }));
  await integrity(jwksResponse({ keys: [{ ...goodEntry, p: "prime" }] }));
  await integrity(jwksResponse({ keys: [{ ...goodEntry, kty: "EC", crv: "P-256" }] }));
  await integrity(jwksResponse({ keys: [{ ...goodEntry, extra: true }] }));
  await integrity(jwksResponse({ keys: [{ ...goodEntry, use: "enc" }] }));
  await integrity(jwksResponse({ keys: [{ ...goodEntry, alg: "RS384" }] }));
  await integrity(jwksResponse({ keys: [] }));
  await integrity(jwksResponse({ keys: [goodEntry], other: [] }));
  await integrity(jwksResponse({ keys: [goodEntry, { ...goodEntry }] }));
  await integrity(jwksResponse({ keys: [goodEntry] }, JWKS_URL, { contentType: "text/plain" }));
  await integrity(jwksResponse({ keys: [goodEntry] }, "https://redirected.example.test/jwks"));
  await integrity(jwksResponse({ keys: [goodEntry] }, JWKS_URL, { body: new TextEncoder().encode("{not json") }));
  await integrity(jwksResponse({ keys: [goodEntry] }, JWKS_URL, { body: new TextEncoder().encode('{"keys":[],"keys":[]}') }));

  // Weak / odd modulus and exponent.
  const weak = rsa2048Key("weak");
  const { generateKeyPairSync } = await import("node:crypto");
  const small = generateKeyPairSync("rsa", { modulusLength: 1024 });
  const smallJwk = small.publicKey.export({ format: "jwk" });
  await integrity(jwksResponse({ keys: [{ ...goodEntry, n: smallJwk.n }] }));
  await integrity(jwksResponse({ keys: [{ ...goodEntry, e: b64url(Buffer.from([4])) }] }));
  await integrity(jwksResponse({ keys: [{ ...goodEntry, e: b64url(Buffer.from([2])) }] }));
  void weak;

  // Defaults use=sig and alg=RS256 are accepted when omitted; e=65537 works.
  const minimal = { kty: "RSA", kid: key.kid, n: key.publicJwk.n, e: key.publicJwk.e };
  const accepted = await verifyWith(jwksResponse({ keys: [minimal] }));
  assert.equal(accepted.verifiedKid, "oidc-key-1");

  // Key number, body and Content-Length limits.
  const threeKeys = [goodEntry, { ...goodEntry, kid: "k2" }, { ...goodEntry, kid: "k3" }];
  await expectContractErrorAsync(() => verifyWith(jwksResponse({ keys: threeKeys }), { maxKeys: 2 }), "limit_exceeded");
  expectInvalidConfig(() => trustConfig({ maxJwksBytes: 100 }));
  const bigBody = { keys: [goodEntry], pad: "x".repeat(2000) };
  await expectContractErrorAsync(() => verifyWith(jwksResponse(bigBody), { maxJwksBytes: 1024 }), "limit_exceeded");
});

test("JWKS transport failures map to unavailable, timeout and integrity_error over real loopback HTTP", async () => {
  const key = rsa2048Key("oidc-key-1");
  const server = await new LoopbackJwksServer().start();
  try {
    const port = new URL(server.url).port;
    const issuer = `http://127.0.0.1:${port}/realms/x`;
    server.document = { keys: [{ kty: "RSA", kid: key.kid, use: "sig", alg: "RS256", n: key.publicJwk.n, e: key.publicJwk.e }] };
    const fetcher = new LoopbackJwksFetcher();
    const verifierFor = (overrides = {}) => {
      const config = new OidcTrustConfig({
        issuer, allowedAudiences: [AUDIENCE], allowedClientIds: [OIDC_FIXTURE.client_id],
        jwksUrl: server.url, forTestsOnly: true, ...overrides,
      });
      const mapping = new StaticMappingSource(mappingFromPrincipal(CORE_FIXTURES.principals.caller_only));
      return {
        verifier: new IdentityVerifier({ oidcTrust: [config], jwksFetcher: fetcher }),
        expectation: new OidcIdentityExpectation({ issuer, audience: AUDIENCE, tenantId: "tenant-a", expectedActorKind: "CALLER_ONLY", effectiveNow: TEST_NOW, mappingSource: mapping }),
      };
    };
    const token = tokenFor(key, baseClaims({ iss: issuer }));
    const call = (overrides) => {
      const { verifier, expectation } = verifierFor(overrides);
      return verifier.verify(OidcCredential.fromString(token), expectation, options());
    };

    server.status = 500;
    await expectContractErrorAsync(() => call(), "unavailable");
    server.status = 404;
    await expectContractErrorAsync(() => call(), "unavailable");
    server.status = 200;
    server.contentType = "text/html";
    await expectContractErrorAsync(() => call(), "integrity_error");
    server.contentType = "application/json";
    server.redirectTo = `http://127.0.0.1:${port}/elsewhere`;
    await expectContractErrorAsync(() => call(), "integrity_error");
    server.redirectTo = null;

    // Declared Content-Length above the configured limit.
    server.document = { keys: [{ kty: "RSA", kid: key.kid, use: "sig", alg: "RS256", n: key.publicJwk.n, e: key.publicJwk.e }], pad: "x".repeat(2000) };
    await expectContractErrorAsync(() => call({ maxJwksBytes: 1024 }), "limit_exceeded");
    server.document = { keys: [{ kty: "RSA", kid: key.kid, use: "sig", alg: "RS256", n: key.publicJwk.n, e: key.publicJwk.e }] };

    // Real loopback timeout.
    server.delayMs = 900;
    await expectContractErrorAsync(() => call({ timeoutSeconds: 0.5 }), "timeout");
    server.delayMs = 0;

    const ok = await call();
    assert.equal(ok.verifiedKid, "oidc-key-1");
  } finally {
    await server.close();
  }

  // Network unreachable: fetch errors surface as unavailable.
  const dead = await new LoopbackJwksServer().start();
  const deadUrl = dead.url;
  const deadPort = new URL(deadUrl).port;
  await dead.close();
  const deadIssuer = `http://127.0.0.1:${deadPort}/realms/x`;
  const deadConfig = new OidcTrustConfig({ issuer: deadIssuer, allowedAudiences: [AUDIENCE], allowedClientIds: [OIDC_FIXTURE.client_id], jwksUrl: deadUrl, forTestsOnly: true });
  const deadVerifier = new IdentityVerifier({ oidcTrust: [deadConfig], jwksFetcher: new LoopbackJwksFetcher() });
  await expectContractErrorAsync(
    () => deadVerifier.verify(OidcCredential.fromString(tokenFor(key, baseClaims({ iss: deadIssuer }))), new OidcIdentityExpectation({
      issuer: deadIssuer, audience: AUDIENCE, tenantId: "tenant-a", expectedActorKind: "CALLER_ONLY", effectiveNow: TEST_NOW,
      mappingSource: new StaticMappingSource(mappingFromPrincipal(CORE_FIXTURES.principals.caller_only)),
    }), options()),
    "unavailable",
  );
});

test("unknown-kid refresh is singleflight, bounded by cooldown and refresh-window budget", async () => {
  const keyA = rsa2048Key("kid-a");
  const keyB = rsa2048Key("kid-b");
  const entryA = { kty: "RSA", kid: keyA.kid, use: "sig", alg: "RS256", n: keyA.publicJwk.n, e: keyA.publicJwk.e };
  const entryB = { kty: "RSA", kid: keyB.kid, use: "sig", alg: "RS256", n: keyB.publicJwk.n, e: keyB.publicJwk.e };
  const fetcher = new StaticJwksFetcher(jwksResponse({ keys: [entryA] }));
  const config = trustConfig({ cacheTtlSeconds: 300, refreshCooldownSeconds: 1, maxUnknownKidRefreshes: 3, refreshWindowSeconds: 60 });
  const mapping = new StaticMappingSource(mappingFromPrincipal(CORE_FIXTURES.principals.caller_only));
  const verifier = new IdentityVerifier({ oidcTrust: [config], jwksFetcher: fetcher });
  const expectationAt = (now) => new OidcIdentityExpectation({
    issuer: ISSUER, audience: AUDIENCE, tenantId: OIDC_FIXTURE.tenant_id,
    expectedActorKind: "CALLER_ONLY", effectiveNow: now, mappingSource: mapping,
  });
  const t0 = new Date(NOW_SECONDS * 1000);
  await verifier.verify(OidcCredential.fromString(tokenFor(keyA)), expectationAt(t0), options());
  assert.equal(fetcher.calls.length, 1);

  // Concurrent unknown kid: one bounded singleflight refresh shared by all waiters.
  fetcher.response = jwksResponse({ keys: [entryA, entryB] });
  let release;
  fetcher.gate = new Promise((resolve) => { release = resolve; });
  const t2 = new Date((NOW_SECONDS + 2) * 1000);
  const tokenB = tokenFor(keyB);
  const pending = [1, 2, 3].map(() => verifier.verify(OidcCredential.fromString(tokenB), expectationAt(t2), options()));
  await new Promise((resolve) => setImmediate(resolve));
  release();
  fetcher.gate = null;
  const results = await Promise.all(pending);
  assert.equal(results.length, 3);
  for (const result of results) assert.equal(result.verifiedKid, "kid-b");
  assert.equal(fetcher.calls.length, 2);

  // Cooldown: fresh cache with unknown kid inside the cooldown is unauthenticated (no fetch).
  const t2b = new Date((NOW_SECONDS + 2) * 1000 + 500);
  await expectContractErrorAsync(
    () => verifier.verify(OidcCredential.fromString(tokenFor(rsa2048Key("kid-c"))), expectationAt(t2b), options()),
    "unauthenticated",
  );
  assert.equal(fetcher.calls.length, 2);

  // Stale cache within cooldown is rate limited (no fetch).
  const staleConfig = trustConfig({ cacheTtlSeconds: 1, refreshCooldownSeconds: 5 });
  const staleFetcher = new StaticJwksFetcher(jwksResponse({ keys: [entryA] }));
  const staleVerifier = new IdentityVerifier({ oidcTrust: [staleConfig], jwksFetcher: staleFetcher });
  await staleVerifier.verify(OidcCredential.fromString(tokenFor(keyA)), expectationAt(t0), options());
  await expectContractErrorAsync(
    () => staleVerifier.verify(OidcCredential.fromString(tokenFor(keyA)), expectationAt(new Date((NOW_SECONDS + 2) * 1000)), options()),
    "rate_limited",
  );
  assert.equal(staleFetcher.calls.length, 1);

  // Clock regression against the last refresh attempt.
  await expectContractErrorAsync(
    () => verifier.verify(OidcCredential.fromString(tokenFor(keyA)), expectationAt(new Date((NOW_SECONDS + 1) * 1000)), options()),
    "clock_regression",
  );

  // Unknown-kid refresh window budget: maxUnknownKidRefreshes = 2 then rate_limited.
  const budgetConfig = trustConfig({ cacheTtlSeconds: 300, refreshCooldownSeconds: 1, maxUnknownKidRefreshes: 2, refreshWindowSeconds: 60 });
  const budgetFetcher = new StaticJwksFetcher(jwksResponse({ keys: [entryA] }));
  const budgetVerifier = new IdentityVerifier({ oidcTrust: [budgetConfig], jwksFetcher: budgetFetcher });
  await budgetVerifier.verify(OidcCredential.fromString(tokenFor(keyA)), expectationAt(t0), options());
  const unknownToken = tokenFor(rsa2048Key("kid-c"));
  await expectContractErrorAsync(
    () => budgetVerifier.verify(OidcCredential.fromString(unknownToken), expectationAt(new Date((NOW_SECONDS + 2) * 1000)), options()),
    "unauthenticated",
  );
  await expectContractErrorAsync(
    () => budgetVerifier.verify(OidcCredential.fromString(unknownToken), expectationAt(new Date((NOW_SECONDS + 4) * 1000)), options()),
    "unauthenticated",
  );
  await expectContractErrorAsync(
    () => budgetVerifier.verify(OidcCredential.fromString(unknownToken), expectationAt(new Date((NOW_SECONDS + 6) * 1000)), options()),
    "rate_limited",
  );
  assert.equal(budgetFetcher.calls.length, 3);

  // Cache TTL equality refresh: at fetchedAt + ttl the cache is stale and refetches.
  const ttlConfig = trustConfig({ cacheTtlSeconds: 10, refreshCooldownSeconds: 1 });
  const ttlFetcher = new StaticJwksFetcher(jwksResponse({ keys: [entryA] }));
  const ttlVerifier = new IdentityVerifier({ oidcTrust: [ttlConfig], jwksFetcher: ttlFetcher });
  await ttlVerifier.verify(OidcCredential.fromString(tokenFor(keyA)), expectationAt(t0), options());
  await ttlVerifier.verify(OidcCredential.fromString(tokenFor(keyA)), expectationAt(new Date((NOW_SECONDS + 9) * 1000)), options());
  assert.equal(ttlFetcher.calls.length, 1);
  await ttlVerifier.verify(OidcCredential.fromString(tokenFor(keyA)), expectationAt(new Date((NOW_SECONDS + 10) * 1000)), options());
  assert.equal(ttlFetcher.calls.length, 2);
});
