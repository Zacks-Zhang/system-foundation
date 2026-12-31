import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign as cryptoSign } from "node:crypto";
import test from "node:test";

import {
  IdTokenVerifier,
  buildAuthorizationUrl,
  codeChallengeS256,
  computeNonceDigest,
  generateNonce,
  generatePkce,
  generateState,
} from "../../dist/oidc.js";
import {
  generateRsa2048Key,
  signRs256Jwt,
  startLoopbackServer,
} from "../support/harness.mjs";

const CLIENT_ID = "portal-bff";
const ISSUER_PATH = "/realms/portal-test";
const NOW = new Date("2026-12-31T12:00:00.000Z");
const NOW_SECONDS = Math.floor(NOW.getTime() / 1000);

function jwksEntry(key) {
  return { ...key.publicJwk, kid: key.kid, use: "sig", alg: "RS256" };
}

function claims(overrides = {}) {
  return {
    iss: null,
    aud: CLIENT_ID,
    azp: CLIENT_ID,
    sub: "subject-1",
    typ: "ID",
    iat: NOW_SECONDS - 10,
    nbf: NOW_SECONDS - 10,
    exp: NOW_SECONDS + 300,
    nonce: "nonce-abcdefghijklmnop",
    ...overrides,
  };
}

function tokenFor(key, payload, headerOverrides = {}) {
  return signRs256Jwt(key, payload, headerOverrides);
}

async function verifierWith(server, port, overrides = {}) {
  return new IdTokenVerifier({
    issuer: `http://127.0.0.1:${port}${ISSUER_PATH}`,
    clientId: CLIENT_ID,
    allowedClientIds: [CLIENT_ID],
    jwksUrl: `http://127.0.0.1:${port}/jwks`,
    forTestsOnly: true,
    timeoutSeconds: 1,
    cacheTtlSeconds: 300,
    refreshCooldownSeconds: 1,
    maxUnknownKidRefreshes: 3,
    refreshWindowSeconds: 60,
    maxClockSkewSeconds: 30,
    maxTokenBytes: 16_384,
    maxJwksBytes: 65_536,
    maxKeys: 8,
    ...overrides,
  });
}

test("PKCE S256 matches RFC 7636 and rejects weak verifiers", () => {
  const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
  assert.equal(codeChallengeS256(verifier), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
  const pair = generatePkce();
  assert.equal(pair.method, "S256");
  assert.match(pair.verifier, /^[A-Za-z0-9._~-]{43,128}$/);
  assert.equal(pair.challenge, codeChallengeS256(pair.verifier));
  assert.throws(() => codeChallengeS256("short"), /code_verifier/);
  assert.throws(() => codeChallengeS256("a".repeat(40) + "!" + "b".repeat(10)), /code_verifier/);
  assert.throws(() => codeChallengeS256("a".repeat(129)), /code_verifier/);
  assert.notEqual(generatePkce().verifier, generatePkce().verifier);
  assert.notEqual(generateState(), generateState());
  assert.notEqual(generateNonce(), generateNonce());
  assert.match(generateState(), /^[A-Za-z0-9_-]{43}$/);
});

test("authorization URL carries the exact required parameters", () => {
  const url = new URL(buildAuthorizationUrl(
    {
      authorizationEndpoint: "http://127.0.0.1:9000/realms/test/protocol/openid-connect/auth",
      clientId: CLIENT_ID,
    },
    {
      state: "state-value",
      nonce: "nonce-value",
      codeChallenge: "challenge-value",
      redirectUri: "http://127.0.0.1:3000/bff/callback",
    },
  ));
  assert.equal(url.searchParams.get("response_type"), "code");
  assert.equal(url.searchParams.get("client_id"), CLIENT_ID);
  assert.equal(url.searchParams.get("redirect_uri"), "http://127.0.0.1:3000/bff/callback");
  assert.equal(url.searchParams.get("scope"), "openid");
  assert.equal(url.searchParams.get("state"), "state-value");
  assert.equal(url.searchParams.get("nonce"), "nonce-value");
  assert.equal(url.searchParams.get("code_challenge"), "challenge-value");
  assert.equal(url.searchParams.get("code_challenge_method"), "S256");
  assert.throws(() => buildAuthorizationUrl(
    { authorizationEndpoint: "http://127.0.0.1:9000/auth?bad=1", clientId: CLIENT_ID },
    { state: "s", nonce: "n", codeChallenge: "c", redirectUri: "http://127.0.0.1:3000/bff/callback" },
  ));
});

test("nonce digest is domain-separated and deterministic", () => {
  const expected = "sha256:" + createHash("sha256")
    .update(Buffer.concat([
      Buffer.from("omni.foundation.portal-login-nonce.v1", "utf8"),
      Buffer.from([0]),
      Buffer.from("nonce-value", "utf8"),
    ]))
    .digest("hex");
  assert.equal(computeNonceDigest("nonce-value"), expected);
});

test("real RSA-2048 JWKS and JWT positive verification", async () => {
  const key = generateRsa2048Key("kid-a");
  const server = await startLoopbackServer((request, response) => {
    if (request.url === "/jwks") {
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JSON.stringify({ keys: [jwksEntry(key)] }));
      return;
    }
    response.writeHead(404);
    response.end();
  });
  try {
    const verifier = await verifierWith(server, server.port);
    const nonceDigest = computeNonceDigest("nonce-abcdefghijklmnop");
    const verified = await verifier.verify(
      tokenFor(key, claims({ iss: `http://127.0.0.1:${server.port}${ISSUER_PATH}` })),
      { expectedNonceDigest: nonceDigest, effectiveNow: NOW },
    );
    assert.equal(verified.issuer, `http://127.0.0.1:${server.port}${ISSUER_PATH}`);
    assert.equal(verified.subject, "subject-1");
    assert.equal(verified.clientId, CLIENT_ID);
    assert.deepEqual(verified.audiences, [CLIENT_ID]);
    assert.equal(verified.keyThumbprint, key.thumbprint);
    assert.equal(verified.verifiedKid, "kid-a");
    // A missing nbf claim is accepted as iat for standard ID tokens.
    const withoutNbf = claims({ iss: `http://127.0.0.1:${server.port}${ISSUER_PATH}` });
    delete withoutNbf.nbf;
    assert.equal((await verifier.verify(tokenFor(key, withoutNbf), { expectedNonceDigest: nonceDigest, effectiveNow: NOW })).subject, "subject-1");
    // Multi-audience ID tokens require azp == client_id.
    const multiAud = claims({ iss: `http://127.0.0.1:${server.port}${ISSUER_PATH}`, aud: [CLIENT_ID, "account"] });
    assert.equal((await verifier.verify(tokenFor(key, multiAud), { expectedNonceDigest: nonceDigest, effectiveNow: NOW })).clientId, CLIENT_ID);
    await assert.rejects(
      verifier.verify(tokenFor(key, claims({ iss: `http://127.0.0.1:${server.port}${ISSUER_PATH}`, aud: [CLIENT_ID, "account"], azp: "other" })), { expectedNonceDigest: nonceDigest, effectiveNow: NOW }),
      (error) => error.status === 401,
    );
  } finally {
    await server.close();
  }
});

test("ID token verifier rejects every malformed, swapped and expired token", async () => {
  const key = generateRsa2048Key("kid-a");
  const server = await startLoopbackServer((request, response) => {
    if (request.url === "/jwks") {
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JSON.stringify({ keys: [jwksEntry(key)] }));
      return;
    }
    response.writeHead(404);
    response.end();
  });
  try {
    const verifier = await verifierWith(server, server.port);
    const issuer = `http://127.0.0.1:${server.port}${ISSUER_PATH}`;
    const nonceDigest = computeNonceDigest("nonce-abcdefghijklmnop");
    const options = { expectedNonceDigest: nonceDigest, effectiveNow: NOW };
    const base = claims({ iss: issuer });
    const hash = createHash("sha256");
    void hash;

    const invalidTokens = [
      ["alg none", tokenFor(key, base, { alg: "none" })],
      ["alg HS256", tokenFor(key, base, { alg: "HS256" })],
      ["bad typ", tokenFor(key, base, { typ: "JWE" })],
      ["jku header", tokenFor(key, base, { jku: "http://127.0.0.1/other" })],
      ["x5u header", tokenFor(key, base, { x5u: "http://127.0.0.1/other" })],
      ["jwk header", tokenFor(key, base, { jwk: { kty: "RSA" } })],
      ["wrong issuer", tokenFor(key, claims({ iss: "http://127.0.0.1:1/realms/other" }))],
      ["wrong audience", tokenFor(key, claims({ iss: issuer, aud: "other-client" }))],
      ["missing audience", tokenFor(key, claims({ iss: issuer, aud: null }))],
      ["duplicate audience", tokenFor(key, claims({ iss: issuer, aud: [CLIENT_ID, CLIENT_ID] }))],
      ["missing nonce", tokenFor(key, claims({ iss: issuer, nonce: undefined }))],
      ["wrong nonce", tokenFor(key, claims({ iss: issuer, nonce: "another-nonce" }))],
      ["expired", tokenFor(key, claims({ iss: issuer, iat: NOW_SECONDS - 100, nbf: NOW_SECONDS - 100, exp: NOW_SECONDS - 1 }))],
      ["nbf future", tokenFor(key, claims({ iss: issuer, nbf: NOW_SECONDS + 120 }))],
      ["iat future", tokenFor(key, claims({ iss: issuer, iat: NOW_SECONDS + 120 }))],
      ["exp equals iat", tokenFor(key, claims({ iss: issuer, iat: NOW_SECONDS, exp: NOW_SECONDS }))],
      ["nbf after exp", tokenFor(key, claims({ iss: issuer, nbf: NOW_SECONDS + 200, exp: NOW_SECONDS + 100 }))],
      ["overflow exp", tokenFor(key, claims({ iss: issuer, exp: 1e16 }))],
      ["access token typ", tokenFor(key, claims({ iss: issuer, typ: "Bearer" }))],
      ["empty subject", tokenFor(key, claims({ iss: issuer, sub: "" }))],
      ["malformed token", "not.a.valid"],
      ["two segments", "abc.def"],
    ];
    for (const [label, token] of invalidTokens) {
      await assert.rejects(
        verifier.verify(token, options),
        (error) => error.status === 401,
        label,
      );
    }
    const tampered = tokenFor(key, base);
    const parts = tampered.split(".");
    const signature = Buffer.from(parts[2], "base64url");
    signature[0] ^= 0x01;
    parts[2] = signature.toString("base64url");
    await assert.rejects(verifier.verify(parts.join("."), options), (error) => error.status === 401);

    const wrongKey = generateRsa2048Key("kid-a");
    await assert.rejects(verifier.verify(tokenFor(wrongKey, base), options), (error) => error.status === 401);
    // Nonce is only required when requested (refresh path).
    const noNonce = claims({ iss: issuer });
    delete noNonce.nonce;
    assert.equal((await verifier.verify(tokenFor(key, noNonce), { expectedNonceDigest: null, effectiveNow: NOW })).subject, "subject-1");
  } finally {
    await server.close();
  }
});

test("JWKS refresh is bounded on unknown kids and never follows redirects", async () => {
  const keyA = generateRsa2048Key("kid-a");
  const keyB = generateRsa2048Key("kid-b");
  let includeB = false;
  let jwksRequests = 0;
  const server = await startLoopbackServer((request, response) => {
    if (request.url === "/jwks") {
      jwksRequests += 1;
      const keys = includeB ? [jwksEntry(keyA), jwksEntry(keyB)] : [jwksEntry(keyA)];
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JSON.stringify({ keys }));
      return;
    }
    response.writeHead(404);
    response.end();
  });
  try {
    const verifier = await verifierWith(server, server.port);
    const issuer = `http://127.0.0.1:${server.port}${ISSUER_PATH}`;
    const nonceDigest = computeNonceDigest("nonce-abcdefghijklmnop");
    const expectedB = tokenFor(keyB, claims({ iss: issuer }));
    await verifier.verify(tokenFor(keyA, claims({ iss: issuer })), { expectedNonceDigest: nonceDigest, effectiveNow: NOW });
    assert.equal(jwksRequests, 1);
    await assert.rejects(
      verifier.verify(expectedB, { expectedNonceDigest: nonceDigest, effectiveNow: new Date(NOW.getTime() + 2000) }),
      (error) => error.status === 401,
    );
    includeB = true;
    const verified = await verifier.verify(expectedB, { expectedNonceDigest: nonceDigest, effectiveNow: new Date(NOW.getTime() + 4000) });
    assert.equal(verified.verifiedKid, "kid-b");
    assert.equal(jwksRequests, 3);
    let rejected = 0;
    for (let step = 0; step < 6; step += 1) {
      const unknown = tokenFor(keyB, claims({ iss: issuer }), { kid: `unknown-${step}` });
      try {
        await verifier.verify(unknown, { expectedNonceDigest: nonceDigest, effectiveNow: new Date(NOW.getTime() + 6000 + step * 2000) });
      } catch (error) {
        rejected += 1;
        assert.ok(error.status === 401 || error.status === 503);
      }
    }
    assert.equal(rejected, 6);
    assert.ok(jwksRequests <= 1 + 1 + 3, `unexpected refresh count ${jwksRequests}`);
  } finally {
    await server.close();
  }

  const redirectServer = await startLoopbackServer((request, response) => {
    if (request.url === "/jwks") {
      response.writeHead(302, { location: "/other" });
      response.end();
      return;
    }
    response.writeHead(500);
    response.end();
  });
  try {
    const verifier = await verifierWith(redirectServer, redirectServer.port);
    await assert.rejects(
      verifier.verify(tokenFor(keyA, claims({ iss: `http://127.0.0.1:${redirectServer.port}${ISSUER_PATH}` })), {
        expectedNonceDigest: computeNonceDigest("nonce-abcdefghijklmnop"),
        effectiveNow: NOW,
      }),
      (error) => error.status === 503,
    );
    assert.ok(redirectServer.requests.every((request) => request.url === "/jwks"));
  } finally {
    await redirectServer.close();
  }
});

test("JWKS validation rejects weak RSA, duplicate children, oversized and malformed documents", async () => {
  const weak = generateKeyPairSync("rsa", { modulusLength: 1024 });
  const weakJwk = weak.publicKey.export({ format: "jwk" });
  const good = generateRsa2048Key("kid-good");
  const issuerFor = (port) => `http://127.0.0.1:${port}${ISSUER_PATH}`;
  const cases = [
    ["weak RSA", { keys: [{ kty: "RSA", kid: "weak", n: weakJwk.n, e: weakJwk.e }] }],
    ["duplicate kid", { keys: [jwksEntry(good), jwksEntry(good)] }],
    ["private key field", { keys: [{ ...jwksEntry(good), d: "AAAA" }] }],
    ["non-JSON type", "text/plain", "{}"],
    ["malformed JSON", "application/json", "{"],
    ["oversized", "application/json", JSON.stringify({ keys: [jwksEntry(good)], pad: "x".repeat(70_000) })],
  ];
  for (const [label, document, contentType = "application/json"] of cases) {
    const server = await startLoopbackServer((request, response) => {
      response.writeHead(200, { "content-type": contentType });
      response.end(typeof document === "string" ? document : JSON.stringify(document));
    });
    try {
      const verifier = await verifierWith(server, server.port);
      await assert.rejects(
        verifier.verify(tokenFor(good, claims({ iss: issuerFor(server.port) })), {
          expectedNonceDigest: computeNonceDigest("nonce-abcdefghijklmnop"),
          effectiveNow: NOW,
        }),
        (error) => error.status === 503,
        label,
      );
    } finally {
      await server.close();
    }
  }
});
