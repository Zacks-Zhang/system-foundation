import assert from "node:assert/strict";
import test, { after, before } from "node:test";

import {
  Cancellation,
  ContractError,
  Deadline,
  OidcCredential,
  OidcIdentityExpectation,
  SystemClock,
} from "@foundation/sdk-node";

import { idTokenVerifierFromConfig } from "../../dist/oidc.js";
import { generateRequestId } from "../../dist/security.js";
import {
  generateRsa2048Key,
  httpRequest,
  pickPort,
  requireRealComponentsEnv,
  setupPortalFixture,
  signRs256Jwt,
  startLoopbackServer,
  startPortalStack,
} from "../support/harness.mjs";

let fixture;
let stack;

before(async () => {
  const bffPort = await pickPort();
  fixture = await setupPortalFixture({ bffPort });
  stack = await startPortalStack(fixture, { useProxy: true });
});

after(async () => {
  await stack?.close();
  await fixture?.cleanup();
});

const TRACEPARENT = "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01";

async function compliantProbe(baseOrigin) {
  const base = new URL(baseOrigin);
  const requests = [
    ["missing context", [["traceparent", TRACEPARENT], ["accept", "application/json"]]],
    ["duplicate context", [
      ["omni-foundation-context", "a.b.c"],
      ["omni-foundation-context", "d.e.f"],
      ["traceparent", TRACEPARENT],
      ["accept", "application/json"],
    ]],
    ["malformed context", [
      ["omni-foundation-context", "not-a-jws"],
      ["traceparent", TRACEPARENT],
      ["accept", "application/json"],
    ]],
    ["untrusted signed context", [
      ["omni-foundation-context", "eyJhbGciOiJFZERTQSJ9.e30.AAAA"],
      ["traceparent", TRACEPARENT],
      ["accept", "application/json"],
    ]],
  ];
  for (const [label, headers] of requests) {
    const response = await httpRequest({
      port: base.port,
      path: "/views/identity",
      rawHeaders: headers,
    });
    if (response.status >= 200 && response.status < 300) {
      throw new Error(`compliant probe rejected: ${label} was accepted with HTTP ${response.status}`);
    }
    if (response.status !== 401 && response.status !== 403) {
      throw new Error(`compliant probe rejected: ${label} returned unexpected HTTP ${response.status}`);
    }
  }
  return true;
}

test("real component configuration binds to the actual Keycloak issuer and JWKS", async () => {
  requireRealComponentsEnv(process.env);
  assert.equal(new URL(fixture.data.issuer).port, process.env.FOUNDATION_TEST_KEYCLOAK_HTTP_PORT);
  assert.equal(fixture.data.jwks_url.startsWith(fixture.data.keycloak_base_url), true);
  const discoveryUrl = new URL(`${fixture.data.issuer}/.well-known/openid-configuration`);
  const discoveryResponse = await httpRequest({
    port: discoveryUrl.port,
    host: discoveryUrl.hostname,
    path: `${discoveryUrl.pathname}${discoveryUrl.search}`,
  });
  assert.equal(discoveryResponse.status, 200);
  const discovery = discoveryResponse.json();
  assert.equal(discovery.issuer, fixture.data.issuer);
  assert.equal(discovery.jwks_uri, fixture.data.jwks_url);
  const jwksUrl = new URL(fixture.data.jwks_url);
  const jwksResponse = await httpRequest({
    port: jwksUrl.port,
    host: jwksUrl.hostname,
    path: `${jwksUrl.pathname}${jwksUrl.search}`,
  });
  assert.equal(jwksResponse.status, 200);
  const jwks = jwksResponse.json();
  assert.ok(Array.isArray(jwks.keys) && jwks.keys.length > 0);
  for (const key of jwks.keys) {
    assert.equal(key.kty, "RSA");
    assert.equal(key.use, "sig");
    assert.equal(key.alg, "RS256");
    assert.equal(["d", "p", "q", "dp", "dq", "qi"].some((field) => field in key), false);
  }
  const config = stack.bff.config;
  assert.equal(config.oidc.issuer, fixture.data.issuer);
  assert.equal(config.oidc.jwksUrl, fixture.data.jwks_url);
});

test("compliant negative probe passes the real View API and rejects a tolerant fake API", async () => {
  assert.equal(await compliantProbe(stack.viewBaseUrl), true);
  const fakeApi = await startLoopbackServer((request, response) => {
    response.writeHead(200, { "content-type": "application/json" });
    response.end(JSON.stringify({ view: { accepted: true } }));
  });
  try {
    await assert.rejects(
      compliantProbe(fakeApi.origin),
      /accepted with HTTP 200/,
    );
    assert.ok(fakeApi.requests.length >= 1);
  } finally {
    await fakeApi.close();
  }
});

test("tokens minted by a self-signed local fake IdP are rejected by the real BFF verifiers", async () => {
  const realJwks = await httpRequest({
    port: new URL(fixture.data.jwks_url).port,
    host: new URL(fixture.data.jwks_url).hostname,
    path: new URL(fixture.data.jwks_url).pathname,
  });
  const realKid = realJwks.json().keys[0].kid;
  const fakeKey = generateRsa2048Key(realKid);
  const fakeUnknownKidKey = generateRsa2048Key("fake-unknown-kid");
  const nowSeconds = Math.floor(Date.now() / 1000);
  const fakeIdClaims = () => ({
    iss: fixture.data.issuer,
    aud: fixture.data.client_id,
    azp: fixture.data.client_id,
    sub: "fake-idp-subject",
    typ: "ID",
    iat: nowSeconds - 10,
    nbf: nowSeconds - 10,
    exp: nowSeconds + 300,
    nonce: "fake-nonce",
  });
  const fakeAccessClaims = () => ({
    iss: fixture.data.issuer,
    aud: fixture.data.api_audience,
    azp: fixture.data.client_id,
    sub: "fake-idp-subject",
    typ: "Bearer",
    iat: nowSeconds - 10,
    nbf: nowSeconds - 10,
    exp: nowSeconds + 300,
  });
  const fakeJwks = { keys: [{ ...fakeKey.publicJwk, kid: fakeKey.kid, use: "sig", alg: "RS256" }] };
  let fakeIdpOrigin = "";
  let fakeTokens = null;
  const fakeIdp = await startLoopbackServer((request, response) => {
    if (request.method === "GET" && request.url === "/realms/fake/.well-known/openid-configuration") {
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JSON.stringify({
        issuer: `http://127.0.0.1:${fakeIdpOrigin}/realms/fake`,
        jwks_uri: `http://127.0.0.1:${fakeIdpOrigin}/realms/fake/protocol/openid-connect/certs`,
      }));
      return;
    }
    if (request.method === "GET" && request.url === "/realms/fake/protocol/openid-connect/certs") {
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JSON.stringify(fakeJwks));
      return;
    }
    if (request.method === "POST" && request.url === "/realms/fake/protocol/openid-connect/token") {
      fakeTokens = {
        token_type: "Bearer",
        access_token: signRs256Jwt(fakeKey, fakeAccessClaims()),
        id_token: signRs256Jwt(fakeKey, fakeIdClaims()),
        refresh_token: "fake-refresh-token",
      };
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JSON.stringify(fakeTokens));
      return;
    }
    response.writeHead(404);
    response.end();
  });
  fakeIdpOrigin = fakeIdp.origin;
  try {
    const tokenUrl = new URL(`${fakeIdp.origin}/realms/fake/protocol/openid-connect/token`);
    const tokenResponse = await httpRequest({
      port: tokenUrl.port,
      method: "POST",
      path: tokenUrl.pathname,
      rawHeaders: [["content-type", "application/x-www-form-urlencoded"]],
      body: "grant_type=password&client_id=portal-bff&username=fake&password=fake",
    });
    assert.equal(tokenResponse.status, 200);
    assert.ok(fakeTokens !== null);
    const fakeConfig = { ...stack.bff.config.oidc };
    const realIdVerifier = idTokenVerifierFromConfig(fakeConfig, "isolated-test");
    await assert.rejects(
      realIdVerifier.verify(fakeTokens.id_token, { expectedNonceDigest: null, effectiveNow: new Date() }),
      (error) => error.status === 401,
    );
    const app = stack.bff.running.app;
    const clock = new SystemClock();
    const expectation = new OidcIdentityExpectation({
      issuer: app.config.oidc.issuer,
      audience: app.config.foundation.apiAudience,
      tenantId: app.config.foundation.tenantId,
      expectedActorKind: "END_USER",
      effectiveNow: new Date(),
      mappingSource: { async resolveMapping() { throw new Error("mapping must not be reached"); } },
      sourceRequestId: generateRequestId(),
    });
    const options = {
      deadline: Deadline.fromTimeoutMs(5000, { monotonicNowNs: clock.monotonic() }),
      cancellation: new Cancellation(),
    };
    await assert.rejects(
      app.verifier.verify(OidcCredential.fromString(fakeTokens.access_token), expectation, options),
      (error) => error instanceof ContractError && ["unauthenticated", "integrity_error", "invalid_request"].includes(error.error_code),
    );
    const unknownKidToken = signRs256Jwt(fakeUnknownKidKey, fakeIdClaims());
    await assert.rejects(
      realIdVerifier.verify(unknownKidToken, { expectedNonceDigest: null, effectiveNow: new Date() }),
      (error) => error.status === 401 || error.status === 503,
    );
    // The fake IdP JWKS key material is not the real Keycloak key material.
    assert.notEqual(fakeKey.publicJwk.n, realJwks.json().keys[0].n);
  } finally {
    await fakeIdp.close();
  }
});

test("tests fail closed instead of skipping when real component environment is missing", async () => {
  assert.throws(() => requireRealComponentsEnv({}), /real component test environment is incomplete/);
  await assert.rejects(
    setupPortalFixture({ bffPort: await pickPort(), env: {} }),
    /real component test environment is incomplete/,
  );
});
