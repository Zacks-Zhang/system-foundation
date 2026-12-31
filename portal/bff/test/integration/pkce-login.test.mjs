import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test, { after, before } from "node:test";

import { principalContextDigest } from "@foundation/sdk-core";
import {
  Cancellation,
  ContractError,
  Deadline,
  IdentityVerifier,
  OidcCredential,
  OidcIdentityExpectation,
  OidcTrustConfig,
  SystemClock,
} from "@foundation/sdk-node";

import {
  LOGIN_STATE_DOMAIN,
  SESSION_HANDLE_DOMAIN,
  domainDigestText,
  generateRequestId,
} from "../../dist/security.js";
import {
  codeChallengeS256,
  computeNonceDigest,
  generateCodeVerifier,
} from "../../dist/oidc.js";
import {
  authorizeAtKeycloak,
  beginLogin,
  createPortalDb,
  decodeJwsPayload,
  findSetCookie,
  headerValueOf,
  httpRequest,
  loginPortal,
  makeStateDir,
  pickPort,
  readSecretFile,
  scanStrings,
  setupPortalFixture,
  startBffInstance,
  startPortalStack,
  submitCallback,
} from "../support/harness.mjs";

let fixture;
let stack;
let db;

before(async () => {
  const bffPort = await pickPort();
  fixture = await setupPortalFixture({ bffPort });
  stack = await startPortalStack(fixture, { useProxy: true });
  db = await createPortalDb(fixture);
});

after(async () => {
  await db?.close();
  await stack?.close();
  await fixture?.cleanup();
});

async function directToken({ issuer, clientId, clientSecret = null, username, password }) {
  const form = new URLSearchParams();
  form.set("grant_type", "password");
  form.set("client_id", clientId);
  form.set("username", username);
  form.set("password", password);
  if (clientSecret !== null) form.set("client_secret", clientSecret);
  const url = new URL(`${issuer}/protocol/openid-connect/token`);
  const response = await httpRequest({
    port: url.port,
    host: url.hostname,
    method: "POST",
    path: `${url.pathname}${url.search}`,
    rawHeaders: [["content-type", "application/x-www-form-urlencoded"]],
    body: form.toString(),
  });
  assert.equal(response.status, 200, "direct grant token endpoint should issue a token");
  return response.json();
}

async function loginSessionCount() {
  const result = await db.query(fixture.data.tenant_id, "SELECT count(*)::int AS count FROM foundation_identity.sessions");
  return result.rows[0].count;
}

test("real Keycloak Authorization Code + PKCE S256 login establishes an opaque server-side session", async () => {
  const login = await beginLogin(stack.bffOrigin, "/dashboard");
  const authorize = new URL(login.authorizeUrl);
  assert.equal(authorize.origin + authorize.pathname, fixture.data.authorization_endpoint);
  assert.equal(authorize.searchParams.get("response_type"), "code");
  assert.equal(authorize.searchParams.get("client_id"), fixture.data.client_id);
  assert.equal(authorize.searchParams.get("redirect_uri"), `http://127.0.0.1:${stack.bff.port}/bff/callback`);
  assert.equal(authorize.searchParams.get("scope"), "openid");
  assert.equal(authorize.searchParams.get("code_challenge_method"), "S256");
  assert.ok(authorize.searchParams.get("state"));
  assert.ok(authorize.searchParams.get("nonce"));
  assert.equal(login.loginCookieAttributes.secure, true);
  assert.equal(login.loginCookieAttributes.httponly, true);
  assert.equal(login.loginCookieAttributes.samesite, "Lax");
  assert.equal(login.loginCookieAttributes.path, "/");
  assert.equal(login.loginCookieAttributes.domain, undefined);

  const stateDigest = domainDigestText(LOGIN_STATE_DOMAIN, authorize.searchParams.get("state"));
  const tx = await db.query(
    fixture.data.tenant_id,
    "SELECT code_verifier, nonce_digest, login_handle_digest, consumed_at, expires_at FROM foundation_identity.portal_login_transactions WHERE tenant_id = $1 AND state_digest = $2",
    [fixture.data.tenant_id, stateDigest],
  );
  assert.equal(tx.rowCount, 1);
  const verifier = tx.rows[0].code_verifier;
  assert.equal(authorize.searchParams.get("code_challenge"), codeChallengeS256(verifier));
  assert.equal(tx.rows[0].nonce_digest, computeNonceDigest(authorize.searchParams.get("nonce")));
  assert.equal(tx.rows[0].consumed_at, null);
  assert.equal(
    tx.rows[0].login_handle_digest,
    domainDigestText("omni.foundation.portal-login-handle.v1", login.loginCookieValue),
  );

  const password = readSecretFile(fixture.data.user_password_file);
  const authorized = await authorizeAtKeycloak(login.authorizeUrl, {
    username: fixture.data.username,
    password,
  });
  const callback = await submitCallback(stack.bffOrigin, authorized.callbackUrl, {
    loginCookie: login.loginCookie,
  });
  assert.equal(callback.status, 302);
  assert.equal(headerValueOf(callback.headers, "location"), "/dashboard");
  assert.equal(headerValueOf(callback.headers, "cache-control"), "no-store");
  const sessionSetCookie = findSetCookie(callback.setCookies, "__Host-portal_session");
  assert.ok(sessionSetCookie !== null);
  assert.equal(sessionSetCookie.value.length, 43);
  assert.equal(sessionSetCookie.attributes.secure, true);
  assert.equal(sessionSetCookie.attributes.httponly, true);
  assert.equal(sessionSetCookie.attributes.samesite, "Lax");
  assert.equal(sessionSetCookie.attributes.path, "/");
  assert.equal(sessionSetCookie.attributes.domain, undefined);
  const clearedLogin = findSetCookie(callback.setCookies, "__Host-portal_login");
  assert.ok(clearedLogin !== null);
  assert.equal(clearedLogin.attributes["max-age"], "0");

  const sessionCookie = `__Host-portal_session=${sessionSetCookie.value}`;
  const sessionResponse = await httpRequest({
    port: stack.bff.port,
    path: "/bff/session",
    rawHeaders: [["cookie", sessionCookie]],
  });
  assert.equal(sessionResponse.status, 200);
  const session = sessionResponse.json();
  assert.equal(session.tenant_id, fixture.data.tenant_id);
  assert.equal(session.caller_id, fixture.data.caller_id);
  assert.equal(session.client_id, fixture.data.client_id);
  assert.equal(session.mapping_id, fixture.data.client_mapping_id);
  assert.equal(session.user_id, fixture.data.user_id);
  assert.equal(session.membership_id, fixture.data.membership_id);
  assert.deepEqual(session.org_unit_ids, [fixture.data.org_unit_id]);
  assert.equal(session.session_epoch, "1");
  assert.equal(session.session_revision, "1");
  assert.equal(session.identity_epoch, "0");
  assert.match(session.session_id, /^sess_[0-9a-f]{32}$/);
  assert.match(session.csrf_token, /^[A-Za-z0-9_-]{43}$/);
  assert.match(session.expires_at, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);

  const consumed = await db.query(
    fixture.data.tenant_id,
    "SELECT consumed_at FROM foundation_identity.portal_login_transactions WHERE tenant_id = $1 AND state_digest = $2",
    [fixture.data.tenant_id, stateDigest],
  );
  assert.ok(consumed.rows[0].consumed_at instanceof Date);

  const stored = await db.query(
    fixture.data.tenant_id,
    `SELECT p.session_handle_digest, p.csrf_token, p.subject_digest, p.id_token, p.access_token, p.refresh_token,
            p.identity_revision::text AS identity_revision, p.identity_epoch::text AS identity_epoch,
            p.session_epoch::text AS session_epoch, p.token_key_thumbprint,
            s.state, s.session_epoch::text AS sessions_epoch, s.revision::text AS sessions_revision
       FROM foundation_identity.portal_sessions p
       JOIN foundation_identity.sessions s ON s.tenant_id = p.tenant_id AND s.session_id = p.session_id
      WHERE p.tenant_id = $1 AND p.session_id = $2`,
    [fixture.data.tenant_id, session.session_id],
  );
  assert.equal(stored.rowCount, 1);
  const row = stored.rows[0];
  assert.equal(row.state, "ACTIVE");
  assert.equal(row.sessions_epoch, "1");
  assert.equal(row.sessions_revision, "1");
  assert.equal(row.session_epoch, "1");
  assert.equal(row.csrf_token, session.csrf_token);
  assert.equal(
    row.session_handle_digest,
    domainDigestText(SESSION_HANDLE_DOMAIN, sessionSetCookie.value),
  );
  assert.match(row.subject_digest, /^sha256:[0-9a-f]{64}$/);
  assert.ok(row.id_token.length > 100);
  assert.ok(row.access_token.length > 100);
  assert.ok(row.refresh_token.length > 100);
  assert.match(row.token_key_thumbprint, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(row.identity_revision, session.identity_revision);
  assert.equal(row.identity_epoch, "0");

  // Group/role/resource claims exist in the real token yet never alter the
  // resolved Foundation principal.
  const accessClaims = decodeJwsPayload(row.access_token);
  assert.ok(Array.isArray(accessClaims.groups) && accessClaims.groups.length > 0);
  assert.ok(accessClaims.realm_access.roles.length > 0);
  assert.ok(accessClaims.resource_access);
  const expectedPrincipal = {
    schema: "omni.foundation.principal-context.v1",
    contract_version: "1.0",
    tenant_id: fixture.data.tenant_id,
    caller_id: fixture.data.caller_id,
    actor_kind: "END_USER",
    client: { client_id: fixture.data.client_id, mapping_id: fixture.data.client_mapping_id },
    end_user: {
      user_id: fixture.data.user_id,
      membership_id: fixture.data.membership_id,
      org_unit_ids: [fixture.data.org_unit_id],
    },
    extensions: {},
  };
  const expectedDigest = principalContextDigest(expectedPrincipal);
  const identityView = await httpRequest({
    port: stack.bff.port,
    path: "/bff/api/views/identity",
    rawHeaders: [["cookie", sessionCookie]],
  });
  assert.equal(identityView.status, 200);
  const view = identityView.json();
  assert.equal(view.view.principal_digest, expectedDigest);
  assert.deepEqual(view.session, {
    tenant_id: session.tenant_id,
    caller_id: session.caller_id,
    client_id: session.client_id,
    mapping_id: session.mapping_id,
    user_id: session.user_id,
    membership_id: session.membership_id,
    org_unit_ids: session.org_unit_ids,
    session_id: session.session_id,
    session_epoch: session.session_epoch,
    session_revision: session.session_revision,
    identity_revision: session.identity_revision,
    identity_epoch: session.identity_epoch,
    expires_at: session.expires_at,
  });
  assert.equal("csrf_token" in view.session, false);

  const secrets = [
    row.id_token,
    row.access_token,
    row.refresh_token,
    readSecretFile(fixture.data.client_secret_file),
  ];
  const surfaces = [
    sessionResponse.text(),
    identityView.text(),
    JSON.stringify(Object.fromEntries(sessionResponse.headers)),
    JSON.stringify(Object.fromEntries(identityView.headers)),
    headerValueOf(callback.headers, "location") ?? "",
  ];
  for (const claim of [accessClaims.groups[0], accessClaims.realm_access.roles[0]]) {
    if (typeof claim === "string") assert.equal(identityView.text().includes(claim), false);
  }
  assert.deepEqual(scanStrings(surfaces, secrets), []);
  assert.equal(sessionResponse.text().includes("Bearer"), false);
});

test("callback rejects wrong state, cross login cookie, expired transaction, duplicates and code replay", async () => {
  const beforeCount = await loginSessionCount();
  const password = readSecretFile(fixture.data.user_password_file);

  const wrongState = await beginLogin(stack.bffOrigin);
  const authorized = await authorizeAtKeycloak(wrongState.authorizeUrl, { username: fixture.data.username, password });
  const tamperedUrl = new URL(authorized.callbackUrl);
  tamperedUrl.searchParams.set("state", "B".repeat(43));
  const wrongStateResponse = await submitCallback(stack.bffOrigin, tamperedUrl.toString(), {
    loginCookie: wrongState.loginCookie,
  });
  assert.equal(wrongStateResponse.status, 401);

  const loginA = await beginLogin(stack.bffOrigin);
  const loginB = await beginLogin(stack.bffOrigin);
  const authorizedA = await authorizeAtKeycloak(loginA.authorizeUrl, { username: fixture.data.username, password });
  const crossCookie = await submitCallback(stack.bffOrigin, authorizedA.callbackUrl, { loginCookie: loginB.loginCookie });
  assert.equal(crossCookie.status, 401);
  const missingCookie = await submitCallback(stack.bffOrigin, authorizedA.callbackUrl);
  assert.equal(missingCookie.status, 401);

  const expiredState = "C".repeat(43);
  const expiredHandle = "D".repeat(43);
  await db.query(
    fixture.data.tenant_id,
    `INSERT INTO foundation_identity.portal_login_transactions
       (tenant_id, state_digest, login_handle_digest, nonce_digest, code_verifier,
        redirect_uri, return_to, issuer, created_at, expires_at)
     VALUES ($1, $2, $3, $4, $5, $6, '/', $7, clock_timestamp() - interval '2 seconds', clock_timestamp() - interval '1 second')`,
    [
      fixture.data.tenant_id,
      domainDigestText(LOGIN_STATE_DOMAIN, expiredState),
      domainDigestText("omni.foundation.portal-login-handle.v1", expiredHandle),
      computeNonceDigest("expired-nonce"),
      generateCodeVerifier(),
      `http://127.0.0.1:${stack.bff.port}/bff/callback`,
      fixture.data.issuer,
    ],
  );
  const expiredResponse = await submitCallback(
    stack.bffOrigin,
    `http://127.0.0.1:${stack.bff.port}/bff/callback?code=expired-code&state=${expiredState}`,
    { loginCookie: `__Host-portal_login=${expiredHandle}` },
  );
  assert.equal(expiredResponse.status, 401);
  const expiredRow = await db.query(
    fixture.data.tenant_id,
    "SELECT consumed_at FROM foundation_identity.portal_login_transactions WHERE tenant_id = $1 AND state_digest = $2",
    [fixture.data.tenant_id, domainDigestText(LOGIN_STATE_DOMAIN, expiredState)],
  );
  assert.equal(expiredRow.rows[0].consumed_at, null);

  const duplicateCode = await submitCallback(
    stack.bffOrigin,
    `http://127.0.0.1:${stack.bff.port}/bff/callback?code=a&code=b&state=${"E".repeat(43)}`,
    { loginCookie: loginA.loginCookie },
  );
  assert.equal(duplicateCode.status, 400);
  const duplicateState = await submitCallback(
    stack.bffOrigin,
    `http://127.0.0.1:${stack.bff.port}/bff/callback?code=a&state=b&state=c`,
    { loginCookie: loginA.loginCookie },
  );
  assert.equal(duplicateState.status, 400);
  const missingParams = await submitCallback(
    stack.bffOrigin,
    `http://127.0.0.1:${stack.bff.port}/bff/callback?code=only-code`,
    { loginCookie: loginA.loginCookie },
  );
  assert.equal(missingParams.status, 400);

  // Real Keycloak rejects a replayed authorization code: consume it directly
  // first, then let the BFF callback exchange the same code.
  const replayLogin = await beginLogin(stack.bffOrigin);
  const replayAuthorized = await authorizeAtKeycloak(replayLogin.authorizeUrl, { username: fixture.data.username, password });
  const replayCallback = new URL(replayAuthorized.callbackUrl);
  const replayStateDigest = domainDigestText(LOGIN_STATE_DOMAIN, replayCallback.searchParams.get("state"));
  const replayTx = await db.query(
    fixture.data.tenant_id,
    "SELECT code_verifier FROM foundation_identity.portal_login_transactions WHERE tenant_id = $1 AND state_digest = $2",
    [fixture.data.tenant_id, replayStateDigest],
  );
  const clientSecret = readSecretFile(fixture.data.client_secret_file);
  const tokenForm = new URLSearchParams({
    grant_type: "authorization_code",
    code: replayCallback.searchParams.get("code"),
    redirect_uri: `http://127.0.0.1:${stack.bff.port}/bff/callback`,
    client_id: fixture.data.client_id,
    client_secret: clientSecret,
    code_verifier: replayTx.rows[0].code_verifier,
  });
  const tokenUrl = new URL(fixture.data.token_endpoint);
  const directExchange = await httpRequest({
    port: tokenUrl.port,
    host: tokenUrl.hostname,
    method: "POST",
    path: `${tokenUrl.pathname}${tokenUrl.search}`,
    rawHeaders: [["content-type", "application/x-www-form-urlencoded"]],
    body: tokenForm.toString(),
  });
  assert.equal(directExchange.status, 200);
  const replayResponse = await submitCallback(stack.bffOrigin, replayAuthorized.callbackUrl, {
    loginCookie: replayLogin.loginCookie,
  });
  assert.equal(replayResponse.status, 401);

  // Real Keycloak rejects a mismatched code_verifier for the PKCE S256 flow.
  const verifierLogin = await beginLogin(stack.bffOrigin);
  const verifierAuthorize = new URL(verifierLogin.authorizeUrl);
  verifierAuthorize.searchParams.set("code_challenge", codeChallengeS256(generateCodeVerifier()));
  let verifierRejectedAtAuthorize = false;
  let verifierCallbackUrl = null;
  try {
    const authorizedVerifier = await authorizeAtKeycloak(verifierAuthorize.toString(), {
      username: fixture.data.username,
      password,
    });
    verifierCallbackUrl = authorizedVerifier.callbackUrl;
  } catch {
    verifierRejectedAtAuthorize = true;
  }
  if (!verifierRejectedAtAuthorize) {
    const verifierResponse = await submitCallback(stack.bffOrigin, verifierCallbackUrl, {
      loginCookie: verifierLogin.loginCookie,
    });
    assert.equal(verifierResponse.status, 401);
  }

  // Real Keycloak client configuration enforces PKCE S256; plain and missing
  // PKCE authorize requests are rejected.
  for (const query of [
    {
      response_type: "code",
      client_id: fixture.data.client_id,
      redirect_uri: `http://127.0.0.1:${stack.bff.port}/bff/callback`,
      scope: "openid",
      state: "f".repeat(43),
      nonce: "g".repeat(43),
      code_challenge: "h".repeat(43),
      code_challenge_method: "plain",
    },
    {
      response_type: "code",
      client_id: fixture.data.client_id,
      redirect_uri: `http://127.0.0.1:${stack.bff.port}/bff/callback`,
      scope: "openid",
      state: "f".repeat(43),
      nonce: "g".repeat(43),
    },
  ]) {
    const authorizeUrl = new URL(fixture.data.authorization_endpoint);
    for (const [name, value] of Object.entries(query)) authorizeUrl.searchParams.set(name, value);
    const response = await httpRequest({
      port: authorizeUrl.port,
      host: authorizeUrl.hostname,
      path: `${authorizeUrl.pathname}${authorizeUrl.search}`,
    });
    const location = headerValueOf(response.headers, "location") ?? "";
    const rejected = response.status === 400
      || (response.status === 302 && (location.includes("error=invalid_request") || location.includes("error=")));
    assert.equal(rejected, true, `PKCE check expected rejection, got ${response.status}`);
  }
  assert.equal(await loginSessionCount(), beforeCount);
});

test("real tokens from other clients and realms and swapped token kinds are rejected", async () => {
  const config = stack.bff.config;
  const oidcTrust = new OidcTrustConfig({
    issuer: config.oidc.issuer,
    allowedAudiences: [...config.oidc.allowedAudiences],
    allowedClientIds: [...config.oidc.allowedClientIds],
    jwksUrl: config.oidc.jwksUrl,
    allowedAlgorithms: ["RS256"],
    forTestsOnly: true,
    timeoutSeconds: 5,
    maxClockSkewSeconds: 30,
    maxTokenBytes: 16384,
    maxJwksBytes: 1048576,
    maxKeys: 128,
  });
  const { NodeJwksFetcher, idTokenVerifierFromConfig } = await import("../../dist/oidc.js");
  const verifier = new IdentityVerifier({ oidcTrust: [oidcTrust], jwksFetcher: new NodeJwksFetcher() });
  const clock = new SystemClock();
  const options = () => ({
    deadline: Deadline.fromTimeoutMs(5000, { monotonicNowNs: clock.monotonic() }),
    cancellation: new Cancellation(),
  });
  const rejectingMappingSource = {
    async resolveMapping() {
      throw new Error("mapping must not be reached for rejected tokens");
    },
  };
  const expectation = (audience = config.foundation.apiAudience) => new OidcIdentityExpectation({
    issuer: config.oidc.issuer,
    audience,
    tenantId: config.foundation.tenantId,
    expectedActorKind: "END_USER",
    effectiveNow: new Date(),
    mappingSource: rejectingMappingSource,
    sourceRequestId: generateRequestId(),
  });

  const password = readSecretFile(fixture.data.user_password_file);
  const otherClientToken = await directToken({
    issuer: fixture.data.issuer,
    clientId: fixture.data.other_client_id,
    username: fixture.data.username,
    password,
  });
  await assert.rejects(
    verifier.verify(OidcCredential.fromString(otherClientToken.access_token), expectation(), options()),
    (error) => error instanceof ContractError && ["unauthenticated", "invalid_request"].includes(error.error_code),
  );

  const otherRealmPassword = readSecretFile(fixture.data.other_realm_password_file);
  const otherRealmToken = await directToken({
    issuer: `${fixture.data.keycloak_base_url}/realms/${fixture.data.secondary_realm}`,
    clientId: fixture.data.other_realm_client_id,
    username: fixture.data.other_realm_username,
    password: otherRealmPassword,
  });
  await assert.rejects(
    verifier.verify(OidcCredential.fromString(otherRealmToken.access_token), expectation(), options()),
    (error) => error instanceof ContractError && ["unauthenticated", "invalid_request"].includes(error.error_code),
  );

  const login = await loginPortal(fixture, stack.bffOrigin);
  assert.equal(login.callbackStatus, 302);
  const row = await db.query(
    fixture.data.tenant_id,
    "SELECT id_token, access_token FROM foundation_identity.portal_sessions WHERE session_id = $1",
    [login.session.session_id],
  );
  const { id_token: realIdToken, access_token: realAccessToken } = row.rows[0];
  const idVerifier = idTokenVerifierFromConfig(config.oidc, config.profile);
  await assert.rejects(
    idVerifier.verify(realAccessToken, { expectedNonceDigest: null, effectiveNow: new Date() }),
    (error) => error.status === 401,
  );
  await assert.rejects(
    verifier.verify(OidcCredential.fromString(realIdToken), expectation(), options()),
    (error) => error instanceof ContractError && ["unauthenticated", "invalid_request"].includes(error.error_code),
  );

  const tampered = realAccessToken.split(".");
  const signature = Buffer.from(tampered[2], "base64url");
  signature[0] ^= 0x01;
  tampered[2] = signature.toString("base64url");
  await assert.rejects(
    verifier.verify(OidcCredential.fromString(tampered.join(".")), expectation(), options()),
    (error) => error instanceof ContractError && error.error_code === "unauthenticated",
  );

  const shortPassword = readSecretFile(fixture.data.short_realm_password_file);
  const shortIssuer = `${fixture.data.keycloak_base_url}/realms/${fixture.data.short_realm}`;
  const shortToken = await directToken({
    issuer: shortIssuer,
    clientId: fixture.data.short_realm_client_id,
    username: fixture.data.short_realm_username,
    password: shortPassword,
  });
  await new Promise((resolve) => setTimeout(resolve, 2300));
  const shortTrust = new OidcTrustConfig({
    issuer: shortIssuer,
    allowedAudiences: [config.foundation.apiAudience],
    allowedClientIds: [fixture.data.short_realm_client_id],
    jwksUrl: `${shortIssuer}/protocol/openid-connect/certs`,
    allowedAlgorithms: ["RS256"],
    forTestsOnly: true,
    timeoutSeconds: 5,
    maxClockSkewSeconds: 0,
    maxTokenBytes: 16384,
    maxJwksBytes: 1048576,
    maxKeys: 128,
  });
  const shortVerifier = new IdentityVerifier({ oidcTrust: [shortTrust], jwksFetcher: new NodeJwksFetcher() });
  await assert.rejects(
    shortVerifier.verify(
      OidcCredential.fromString(shortToken.access_token),
      new OidcIdentityExpectation({
        issuer: shortIssuer,
        audience: config.foundation.apiAudience,
        tenantId: config.foundation.tenantId,
        expectedActorKind: "END_USER",
        effectiveNow: new Date(),
        mappingSource: rejectingMappingSource,
        sourceRequestId: generateRequestId(),
      }),
      options(),
    ),
    (error) => error instanceof ContractError && error.error_code === "unauthenticated",
  );
  const shortIdVerifier = idTokenVerifierFromConfig(
    {
      ...config.oidc,
      issuer: shortIssuer,
      clientId: fixture.data.short_realm_client_id,
      allowedClientIds: [fixture.data.short_realm_client_id],
      jwksUrl: `${shortIssuer}/protocol/openid-connect/certs`,
      clockSkewSeconds: 0,
    },
    "isolated-test",
  );
  if (typeof shortToken.id_token === "string" && shortToken.id_token.length > 0) {
    await assert.rejects(
      shortIdVerifier.verify(shortToken.id_token, { expectedNonceDigest: null, effectiveNow: new Date() }),
      (error) => error.status === 401,
    );
  }
});

test("unmapped, disabled, expired and multi-membership mappings fail closed", async () => {
  const unmapped = await loginPortal(fixture, stack.bffOrigin, {
    username: fixture.data.unmapped_username,
    passwordFile: fixture.data.unmapped_password_file,
  });
  assert.equal(unmapped.callbackStatus, 401);
  assert.equal(unmapped.sessionCookie, null);

  for (const op of [
    "disable-mapping",
    "expire-mapping",
    "disable-user",
    "disable-membership",
    "disable-org-unit",
    "disable-caller",
    "disable-client-mapping",
  ]) {
    const bffPort = await pickPort();
    const freshFixture = await setupPortalFixture({ bffPort });
    const origin = `http://127.0.0.1:${bffPort}`;
    let bff;
    try {
      bff = await startBffInstance(freshFixture, {
        origin,
        port: bffPort,
        stateDir: makeStateDir(freshFixture.workdir),
        viewBaseUrl: "http://127.0.0.1:1",
      });
      await freshFixture.identityOp(op);
      const result = await loginPortal(freshFixture, origin);
      assert.equal(result.callbackStatus, 401, op);
      assert.equal(result.sessionCookie, null, op);
    } finally {
      await bff?.close();
      await freshFixture?.cleanup();
    }
  }

  const session = await loginPortal(fixture, stack.bffOrigin);
  assert.equal(session.callbackStatus, 302);
  await fixture.identityOp("add-membership");
  const afterAdd = await httpRequest({
    port: stack.bff.port,
    path: "/bff/session",
    rawHeaders: [["cookie", session.sessionCookie]],
  });
  assert.equal(afterAdd.status, 401);
  const relogin = await loginPortal(fixture, stack.bffOrigin);
  assert.equal(relogin.callbackStatus, 401);
});
