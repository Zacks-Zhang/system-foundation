import assert from "node:assert/strict";
import test, { after, before } from "node:test";

import { SESSION_HANDLE_DOMAIN, domainDigestText } from "../../dist/security.js";
import { loadSessionContext } from "../../dist/store.js";
import {
  createPortalDb,
  findSetCookie,
  httpRequest,
  loginPortal,
  pickPort,
  setupPortalFixture,
  startPortalStack,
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

async function dbSnapshot(sessionId) {
  const sessions = await db.query(
    fixture.data.tenant_id,
    "SELECT state, session_epoch::text AS epoch, revision::text AS revision FROM foundation_identity.sessions WHERE tenant_id = $1 AND session_id = $2",
    [fixture.data.tenant_id, sessionId],
  );
  const portal = await db.query(
    fixture.data.tenant_id,
    "SELECT state, last_seen_at, identity_revision::text AS identity_revision FROM foundation_identity.portal_sessions WHERE tenant_id = $1 AND session_id = $2",
    [fixture.data.tenant_id, sessionId],
  );
  const revocations = await db.query(
    fixture.data.tenant_id,
    "SELECT count(*)::int AS count FROM foundation_identity.portal_session_revocations WHERE tenant_id = $1",
    [fixture.data.tenant_id],
  );
  return JSON.stringify({ sessions: sessions.rows, portal: portal.rows, revocations: revocations.rows });
}

function assertNoCors(response) {
  assert.equal(response.headers.has("access-control-allow-origin"), false);
  assert.equal(response.headers.has("access-control-allow-credentials"), false);
}

function write(port, path, { cookie = null, csrf = null, origin = "http://127.0.0.1:1", referer = null, contentType = "application/json", body = "{}" }) {
  const rawHeaders = [];
  if (cookie !== null) rawHeaders.push(["cookie", cookie]);
  if (csrf !== null) rawHeaders.push(["x-portal-csrf", csrf]);
  if (origin !== null) rawHeaders.push(["origin", origin]);
  if (referer !== null) rawHeaders.push(["referer", referer]);
  if (contentType !== null) rawHeaders.push(["content-type", contentType]);
  return httpRequest({ port, method: "POST", path, rawHeaders, body });
}

test("session cookie validation, CSRF/Origin negatives and CORS denial keep the session untouched", async () => {
  const login = await loginPortal(fixture, stack.bffOrigin, { returnTo: "/dashboard" });
  assert.equal(login.callbackStatus, 302);
  const session = login.session;
  const sessionCookie = login.sessionCookie;
  const csrfToken = login.csrfToken;

  const missingCookie = await httpRequest({ port: stack.bff.port, path: "/bff/session" });
  assert.equal(missingCookie.status, 401);
  const cleared = findSetCookie(missingCookie.setCookies, "__Host-portal_session");
  assert.ok(cleared !== null && cleared.attributes["max-age"] === "0");
  const duplicateCookie = await httpRequest({
    port: stack.bff.port,
    path: "/bff/session",
    rawHeaders: [["cookie", `${sessionCookie}; ${sessionCookie}`]],
  });
  assert.equal(duplicateCookie.status, 400);
  const malformedCookie = await httpRequest({
    port: stack.bff.port,
    path: "/bff/session",
    rawHeaders: [["cookie", "__Host-portal_session=too-short"]],
  });
  assert.equal(malformedCookie.status, 400);

  const secondLogin = await loginPortal(fixture, stack.bffOrigin);
  assert.equal(secondLogin.callbackStatus, 302);

  const snapshotBefore = await dbSnapshot(session.session_id);
  const negatives = [
    ["missing CSRF", () => write(stack.bff.port, "/bff/logout", { cookie: sessionCookie, origin: stack.bffOrigin }), 403, "csrf_failed"],
    ["wrong CSRF", () => write(stack.bff.port, "/bff/logout", { cookie: sessionCookie, csrf: "X".repeat(43), origin: stack.bffOrigin }), 403, "csrf_failed"],
    ["cross-session CSRF", () => write(stack.bff.port, "/bff/logout", { cookie: sessionCookie, csrf: secondLogin.csrfToken, origin: stack.bffOrigin }), 403, "csrf_failed"],
    ["cross-origin Origin", () => write(stack.bff.port, "/bff/logout", { cookie: sessionCookie, csrf: csrfToken, origin: "http://evil.example" }), 403, "origin_rejected"],
    ["Origin null", () => write(stack.bff.port, "/bff/logout", { cookie: sessionCookie, csrf: csrfToken, origin: "null" }), 403, "origin_rejected"],
    ["cross-origin Referer", () => write(stack.bff.port, "/bff/logout", { cookie: sessionCookie, csrf: csrfToken, origin: null, referer: "http://evil.example/page" }), 403, "origin_rejected"],
    ["Origin and Referer missing", () => write(stack.bff.port, "/bff/logout", { cookie: sessionCookie, csrf: csrfToken, origin: null }), 403, "origin_rejected"],
    ["SameSite-only logout without CSRF or Origin", () => write(stack.bff.port, "/bff/logout", { cookie: sessionCookie, origin: null }), 403, "origin_rejected"],
    ["SameSite-only refresh without CSRF or Origin", () => write(stack.bff.port, "/bff/session/refresh", { cookie: sessionCookie, origin: null }), 403, "origin_rejected"],
    ["refresh missing CSRF", () => write(stack.bff.port, "/bff/session/refresh", { cookie: sessionCookie, origin: stack.bffOrigin }), 403, "csrf_failed"],
    ["form content type", () => write(stack.bff.port, "/bff/logout", { cookie: sessionCookie, csrf: csrfToken, origin: stack.bffOrigin, contentType: "application/x-www-form-urlencoded", body: "a=b" }), 400, "invalid_request"],
    ["text/plain content type", () => write(stack.bff.port, "/bff/logout", { cookie: sessionCookie, csrf: csrfToken, origin: stack.bffOrigin, contentType: "text/plain", body: "{}" }), 400, "invalid_request"],
    ["malformed JSON", () => write(stack.bff.port, "/bff/logout", { cookie: sessionCookie, csrf: csrfToken, origin: stack.bffOrigin, body: "{" }), 400, "invalid_request"],
    ["oversized body", () => write(stack.bff.port, "/bff/logout", { cookie: sessionCookie, csrf: csrfToken, origin: stack.bffOrigin, body: JSON.stringify({ pad: "x".repeat(20_000) }) }), 413, "payload_too_large"],
  ];
  for (const [label, makeRequest, expectedStatus, expectedCode] of negatives) {
    const response = await makeRequest();
    assert.equal(response.status, expectedStatus, label);
    assert.equal(response.json().error_code, expectedCode, label);
    assert.equal(response.headers.get("cache-control"), "no-store", label);
    assertNoCors(response);
    assert.equal(await dbSnapshot(session.session_id), snapshotBefore, label);
  }

  const crossOriginPreflight = await httpRequest({
    port: stack.bff.port,
    method: "OPTIONS",
    path: "/bff/logout",
    rawHeaders: [["origin", "http://evil.example"], ["access-control-request-method", "POST"]],
  });
  assert.equal(crossOriginPreflight.status, 403);
  assert.equal(crossOriginPreflight.json().error_code, "origin_rejected");
  assertNoCors(crossOriginPreflight);
  const sameOriginPreflight = await httpRequest({
    port: stack.bff.port,
    method: "OPTIONS",
    path: "/bff/logout",
    rawHeaders: [["origin", stack.bffOrigin], ["access-control-request-method", "POST"]],
  });
  assert.equal(sameOriginPreflight.status, 204);
  assertNoCors(sameOriginPreflight);
  assertNoCors(login.sessionResponse);

  assert.equal(await dbSnapshot(session.session_id), snapshotBefore);

  const validLogout = await write(stack.bff.port, "/bff/logout", {
    cookie: sessionCookie,
    csrf: csrfToken,
    origin: stack.bffOrigin,
  });
  assert.equal(validLogout.status, 204);
  const logoutClear = findSetCookie(validLogout.setCookies, "__Host-portal_session");
  assert.ok(logoutClear !== null && logoutClear.attributes["max-age"] === "0");
  const afterLogout = await dbSnapshot(session.session_id);
  assert.notEqual(afterLogout, snapshotBefore);
  const afterSession = await httpRequest({
    port: stack.bff.port,
    path: "/bff/session",
    rawHeaders: [["cookie", sessionCookie]],
  });
  assert.equal(afterSession.status, 401);
});

test("session idle and absolute expiry boundaries fail at the exact equality point", async () => {
  const login = await loginPortal(fixture, stack.bffOrigin);
  assert.equal(login.callbackStatus, 302);
  const handle = login.sessionCookie.split("=", 2)[1];
  const app = stack.bff.running.app;
  const rows = await db.query(
    fixture.data.tenant_id,
    "SELECT last_seen_at, expires_at, session_id FROM foundation_identity.portal_sessions WHERE tenant_id = $1 AND session_id = $2",
    [fixture.data.tenant_id, login.session.session_id],
  );
  const row = rows.rows[0];
  const digest = domainDigestText(SESSION_HANDLE_DOMAIN, handle);
  const idleSeconds = stack.bff.config.lifecycle.sessionIdleSeconds;
  const beforeIdle = new Date(row.last_seen_at.getTime() + idleSeconds * 1000 - 1);
  const atIdle = new Date(row.last_seen_at.getTime() + idleSeconds * 1000);
  assert.equal(await loadSessionContext(app.db, app.mappingConfig, digest, { idleSeconds, touch: false, now: beforeIdle }) === null, false);
  assert.equal(await loadSessionContext(app.db, app.mappingConfig, digest, { idleSeconds, touch: false, now: atIdle }) === null, true);

  const beforeAbsolute = new Date(row.expires_at.getTime() - 1);
  const atAbsolute = new Date(row.expires_at.getTime());
  assert.equal(await loadSessionContext(app.db, app.mappingConfig, digest, { idleSeconds: 100_000, touch: false, now: beforeAbsolute }) === null, false);
  assert.equal(await loadSessionContext(app.db, app.mappingConfig, digest, { idleSeconds: 100_000, touch: false, now: atAbsolute }) === null, true);
});

test("external revocation, identity epoch changes and idle expiry reject the next request", async () => {
  const bffPort = await pickPort();
  const freshFixture = await setupPortalFixture({ bffPort });
  let freshStack;
  let freshDb;
  try {
    freshStack = await startPortalStack(freshFixture, { useProxy: true });
    freshDb = await createPortalDb(freshFixture);
    const login = await loginPortal(freshFixture, freshStack.bffOrigin, { returnTo: "/" });
    assert.equal(login.callbackStatus, 302);
    const epochBefore = Number(login.session.identity_epoch);
    const mutated = await freshFixture.identityOp("disable-org-unit");
    assert.equal(Number(mutated.identity_epoch), epochBefore + 1);
    const afterEpoch = await httpRequest({
      port: freshStack.bff.port,
      path: "/bff/session",
      rawHeaders: [["cookie", login.sessionCookie]],
    });
    assert.equal(afterEpoch.status, 401);
    assert.equal(afterEpoch.json().error_code, "unauthenticated");
    assert.ok(findSetCookie(afterEpoch.setCookies, "__Host-portal_session") !== null);
    const viewAfterEpoch = await httpRequest({
      port: freshStack.bff.port,
      path: "/bff/api/views/identity",
      rawHeaders: [["cookie", login.sessionCookie]],
    });
    assert.equal(viewAfterEpoch.status, 401);
    assert.equal(freshStack.proxy.requests.length, 0);
    const row = await freshDb.query(
      freshFixture.data.tenant_id,
      "SELECT state FROM foundation_identity.sessions WHERE tenant_id = $1 AND session_id = $2",
      [freshFixture.data.tenant_id, login.session.session_id],
    );
    assert.equal(row.rows[0].state, "ACTIVE");

    const secondFixturePort = await pickPort();
    const secondFixture = await setupPortalFixture({ bffPort: secondFixturePort });
    let secondStack;
    let secondDb;
    try {
      secondStack = await startPortalStack(secondFixture, { useProxy: true });
      secondDb = await createPortalDb(secondFixture);
      const secondLogin = await loginPortal(secondFixture, secondStack.bffOrigin);
      assert.equal(secondLogin.callbackStatus, 302);
      await secondDb.query(
        secondFixture.data.tenant_id,
        `UPDATE foundation_identity.sessions
            SET state = 'REVOKED', session_epoch = session_epoch + 1, revision = revision + 1,
                revoked_at = clock_timestamp(), updated_at = clock_timestamp()
          WHERE tenant_id = $1 AND session_id = $2`,
        [secondFixture.data.tenant_id, secondLogin.session.session_id],
      );
      const afterRevoke = await httpRequest({
        port: secondStack.bff.port,
        path: "/bff/session",
        rawHeaders: [["cookie", secondLogin.sessionCookie]],
      });
      assert.equal(afterRevoke.status, 401);

      // Idle expiry is exercised at the exact boundary through the real store
      // path above; the database check keeps last_seen_at >= created_at and the
      // session timestamp columns immutable, so HTTP idle expiry cannot be
      // backdated without waiting for the configured window.
    } finally {
      await secondDb?.close();
      await secondStack?.close();
      await secondFixture?.cleanup();
    }
  } finally {
    await freshDb?.close();
    await freshStack?.close();
    await freshFixture?.cleanup();
  }
});
