import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import path from "node:path";
import test, { after, before } from "node:test";

import {
  REPO_ROOT,
  createPortalDb,
  findSetCookie,
  httpRequest,
  loginPortal,
  makeBffEnv,
  makeStateDir,
  pickPort,
  readSecretFile,
  scanStrings,
  setupPortalFixture,
  startBffInstance,
  startPortalStack,
  writeProtectedFile,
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

function logoutRequest(origin, cookie, csrf, extra = {}) {
  return httpRequest({
    port: new URL(origin).port || stack.bff.port,
    method: "POST",
    path: "/bff/logout",
    rawHeaders: [
      ["cookie", cookie],
      ["x-portal-csrf", csrf],
      ["origin", origin],
      ["content-type", "application/json"],
      ...(extra.headers ?? []),
    ],
    body: extra.body ?? "{}",
  });
}

async function storedSession(sessionId) {
  const result = await db.query(
    fixture.data.tenant_id,
    `SELECT s.state AS session_state, s.session_epoch::text AS session_epoch, s.revision::text AS session_revision,
            s.revoked_at AS session_revoked_at,
            p.state AS portal_state, p.revocation_reason, p.id_token, p.access_token, p.refresh_token,
            p.revoked_at AS portal_revoked_at
       FROM foundation_identity.sessions s
       JOIN foundation_identity.portal_sessions p
         ON p.tenant_id = s.tenant_id AND p.session_id = s.session_id
      WHERE s.tenant_id = $1 AND s.session_id = $2`,
    [fixture.data.tenant_id, sessionId],
  );
  return result.rows[0];
}

async function revocationsFor(sessionId) {
  const result = await db.query(
    fixture.data.tenant_id,
    `SELECT revocation_id, reason_code, state, attempts, last_error_code, next_attempt_at, completed_at
       FROM foundation_identity.portal_session_revocations
      WHERE tenant_id = $1 AND session_id = $2`,
    [fixture.data.tenant_id, sessionId],
  );
  return result.rows;
}

async function refreshGrant(refreshToken) {
  const form = new URLSearchParams({
    grant_type: "refresh_token",
    refresh_token: refreshToken,
    client_id: fixture.data.client_id,
    client_secret: readSecretFile(fixture.data.client_secret_file),
  });
  const url = new URL(fixture.data.token_endpoint);
  return httpRequest({
    port: url.port,
    host: url.hostname,
    method: "POST",
    path: `${url.pathname}${url.search}`,
    rawHeaders: [["content-type", "application/x-www-form-urlencoded"]],
    body: form.toString(),
  });
}

function runMaintenance(overrides = {}) {
  const env = {
    ...process.env,
    ...makeBffEnv(fixture, {
      origin: stack.bffOrigin,
      port: stack.bff.port,
      stateDir: stack.bff.stateDir,
      viewBaseUrl: stack.viewBaseUrl,
    }),
    ...overrides,
  };
  const result = spawnSync(
    process.execPath,
    [path.join(REPO_ROOT, "portal/bff/dist/cli.js"), "maintenance", "revoke-pending", "--once", "--limit", "10"],
    { cwd: REPO_ROOT, env, encoding: "utf8" },
  );
  return result;
}

async function captureLogs(work) {
  const original = process.stdout.write.bind(process.stdout);
  const chunks = [];
  process.stdout.write = (chunk, encoding, callback) => {
    chunks.push(String(chunk));
    if (typeof encoding === "function") encoding();
    else if (typeof callback === "function") callback();
    return true;
  };
  try {
    const result = await work();
    return { result, output: chunks.join("") };
  } finally {
    process.stdout.write = original;
  }
}

test("CSRF or cross-origin logout is rejected without revoking Foundation or Keycloak state", async () => {
  const login = await loginPortal(fixture, stack.bffOrigin);
  assert.equal(login.callbackStatus, 302);
  const before = await storedSession(login.session.session_id);
  assert.equal(before.session_state, "ACTIVE");
  assert.equal(before.session_epoch, "1");

  const missingCsrf = await httpRequest({
    port: stack.bff.port,
    method: "POST",
    path: "/bff/logout",
    rawHeaders: [
      ["cookie", login.sessionCookie],
      ["origin", stack.bffOrigin],
      ["content-type", "application/json"],
    ],
    body: "{}",
  });
  assert.equal(missingCsrf.status, 403);
  assert.equal(missingCsrf.json().error_code, "csrf_failed");
  const crossOrigin = await logoutRequest("http://evil.example", login.sessionCookie, login.csrfToken);
  assert.equal(crossOrigin.status, 403);
  assert.equal(crossOrigin.json().error_code, "origin_rejected");
  const after = await storedSession(login.session.session_id);
  assert.deepEqual(after, before);
  assert.equal((await revocationsFor(login.session.session_id)).length, 0);

  const stillValid = await refreshGrant(before.refresh_token);
  assert.equal(stillValid.status, 200, "Keycloak refresh token must remain usable after rejected logout");
});

test("valid logout revokes Foundation first, then real Keycloak RFC 7009 token, and is idempotent", async () => {
  const login = await loginPortal(fixture, stack.bffOrigin);
  assert.equal(login.callbackStatus, 302);
  const before = await storedSession(login.session.session_id);
  assert.equal(before.session_state, "ACTIVE");
  const proxyBefore = stack.proxy.requests.length;

  const logout = await logoutRequest(stack.bffOrigin, login.sessionCookie, login.csrfToken);
  assert.equal(logout.status, 204);
  const cleared = findSetCookie(logout.setCookies, "__Host-portal_session");
  assert.ok(cleared !== null && cleared.attributes["max-age"] === "0");
  assert.equal(logout.headers.get("cache-control"), "no-store");

  const after = await storedSession(login.session.session_id);
  assert.equal(after.session_state, "REVOKED");
  assert.equal(after.session_epoch, "2");
  assert.equal(after.session_revision, "2");
  assert.ok(after.session_revoked_at instanceof Date);
  assert.equal(after.portal_state, "REVOKED");
  assert.equal(after.revocation_reason, "SESSION_LOGOUT");
  assert.ok(after.portal_revoked_at instanceof Date);
  assert.equal(after.id_token, null);
  assert.equal(after.access_token, null);
  assert.equal(after.refresh_token, null);

  const revocations = await revocationsFor(login.session.session_id);
  assert.equal(revocations.length, 1);
  assert.equal(revocations[0].reason_code, "SESSION_LOGOUT");
  assert.equal(revocations[0].state, "DONE");
  assert.equal(revocations[0].attempts, 1);
  assert.equal(revocations[0].last_error_code, null);
  assert.ok(revocations[0].completed_at instanceof Date);

  const oldCookie = await httpRequest({
    port: stack.bff.port,
    path: "/bff/session",
    rawHeaders: [["cookie", login.sessionCookie]],
  });
  assert.equal(oldCookie.status, 401);
  assert.ok(findSetCookie(oldCookie.setCookies, "__Host-portal_session") !== null);
  const oldView = await httpRequest({
    port: stack.bff.port,
    path: "/bff/api/views/identity",
    rawHeaders: [["cookie", login.sessionCookie]],
  });
  assert.equal(oldView.status, 401);
  assert.equal(stack.proxy.requests.length, proxyBefore, "no upstream context call may occur after logout");

  const revokedRefresh = await refreshGrant(before.refresh_token);
  assert.ok([400, 401].includes(revokedRefresh.status), "real Keycloak must reject the revoked refresh token");

  const repeat = await logoutRequest(stack.bffOrigin, login.sessionCookie, login.csrfToken);
  assert.equal(repeat.status, 204);
  assert.ok(findSetCookie(repeat.setCookies, "__Host-portal_session") !== null);
  const repeatState = await storedSession(login.session.session_id);
  assert.equal(repeatState.session_epoch, "2");
  assert.equal(repeatState.session_revision, "2");
  assert.equal((await revocationsFor(login.session.session_id)).length, 1);

  const noCookie = await httpRequest({
    port: stack.bff.port,
    method: "POST",
    path: "/bff/logout",
    rawHeaders: [["origin", stack.bffOrigin], ["content-type", "application/json"]],
    body: "{}",
  });
  assert.equal(noCookie.status, 204);
  const randomCookie = await logoutRequest(stack.bffOrigin, `__Host-portal_session=${"Z".repeat(43)}`, "X".repeat(43));
  assert.equal(randomCookie.status, 204);
});

test("Keycloak revocation failure stays PENDING with alerts, keeps Foundation rejection, and maintenance completes", async () => {
  const login = await loginPortal(fixture, stack.bffOrigin);
  assert.equal(login.callbackStatus, 302);
  const stored = await storedSession(login.session.session_id);
  const wrongSecretFile = path.join(fixture.workdir, "wrong-client-secret.txt");
  writeProtectedFile(wrongSecretFile, "wrong-secret-value\n");
  const failingPort = await pickPort();
  const failingOrigin = `http://127.0.0.1:${failingPort}`;
  const failingBff = await startBffInstance(fixture, {
    origin: failingOrigin,
    port: failingPort,
    stateDir: makeStateDir(fixture.workdir),
    viewBaseUrl: stack.viewBaseUrl,
    overrides: {
      FOUNDATION_PORTAL_OIDC_CLIENT_SECRET_FILE: wrongSecretFile,
      FOUNDATION_PORTAL_REVOCATION_RETRY_MAX_ATTEMPTS: "5",
      FOUNDATION_PORTAL_REVOCATION_RETRY_BACKOFF_MS: "10",
    },
  });
  try {
    const { result: logout, output } = await captureLogs(async () => {
      const response = await logoutRequest(failingOrigin, login.sessionCookie, login.csrfToken);
      await new Promise((resolve) => setTimeout(resolve, 20));
      return response;
    });
    assert.equal(logout.status, 204);
    const after = await storedSession(login.session.session_id);
    assert.equal(after.session_state, "REVOKED");
    assert.equal(after.session_epoch, "2");
    assert.equal(after.session_revision, "2");
    assert.equal(after.portal_state, "REVOKED");
    assert.equal(after.id_token, stored.id_token);
    assert.equal(after.access_token, stored.access_token);
    assert.equal(after.refresh_token, stored.refresh_token);
    const revocations = await revocationsFor(login.session.session_id);
    assert.equal(revocations[0].state, "PENDING");
    assert.equal(revocations[0].attempts, 1);
    assert.match(revocations[0].last_error_code, /^http_\d{3}$|unreachable|timeout/);
    assert.ok(revocations[0].completed_at === null);
    assert.ok(revocations[0].next_attempt_at instanceof Date);
    assert.ok(output.includes("portal.session_revocation.pending"), "structured alert must be emitted");
    assert.ok(output.includes(login.session.session_id));
    assert.ok(output.includes(revocations[0].revocation_id));
    const logLines = output.split("\n").filter((line) => line.includes("portal.session_revocation.pending"));
    assert.equal(logLines.length >= 1, true);
    for (const line of logLines) {
      assert.deepEqual(
        scanStrings(line, [
          stored.id_token,
          stored.access_token,
          stored.refresh_token,
          readSecretFile(fixture.data.client_secret_file),
          readSecretFile(fixture.data.user_password_file),
          login.sessionCookie.split("=", 2)[1],
        ]),
        [],
      );
    }

    const rejectedView = await httpRequest({
      port: stack.bff.port,
      path: "/bff/api/views/identity",
      rawHeaders: [["cookie", login.sessionCookie]],
    });
    assert.equal(rejectedView.status, 401, "Foundation rejection is effective despite Keycloak failure");

    const maintenance = runMaintenance();
    assert.equal(maintenance.status, 0, maintenance.stderr);
    const summary = JSON.parse(maintenance.stdout.trim());
    assert.equal(summary.status, "ok");
    assert.equal(summary.operation, "revoke-pending");
    assert.equal(summary.done, 1);
    assert.equal(summary.pending, 0);
    const completed = await revocationsFor(login.session.session_id);
    assert.equal(completed[0].state, "DONE");
    assert.equal(completed[0].attempts, 2);
    assert.equal(completed[0].last_error_code, null);
    assert.ok(completed[0].completed_at instanceof Date);
    const cleared = await storedSession(login.session.session_id);
    assert.equal(cleared.id_token, null);
    assert.equal(cleared.access_token, null);
    assert.equal(cleared.refresh_token, null);
    const afterMaintenanceRefresh = await refreshGrant(stored.refresh_token);
    assert.ok([400, 401].includes(afterMaintenanceRefresh.status));

    const secondMaintenance = runMaintenance();
    assert.equal(secondMaintenance.status, 0);
    assert.equal(JSON.parse(secondMaintenance.stdout.trim()).processed, 0);
  } finally {
    await failingBff.close();
  }
});

test("exhausted revocation retries become terminal FAILED and never revive the Foundation session", async () => {
  const login = await loginPortal(fixture, stack.bffOrigin);
  assert.equal(login.callbackStatus, 302);
  const wrongSecretFile = path.join(fixture.workdir, "wrong-client-secret-failed.txt");
  writeProtectedFile(wrongSecretFile, "wrong-secret-failed\n");
  const failingPort = await pickPort();
  const failingOrigin = `http://127.0.0.1:${failingPort}`;
  const failingBff = await startBffInstance(fixture, {
    origin: failingOrigin,
    port: failingPort,
    stateDir: makeStateDir(fixture.workdir),
    viewBaseUrl: stack.viewBaseUrl,
    overrides: {
      FOUNDATION_PORTAL_OIDC_CLIENT_SECRET_FILE: wrongSecretFile,
      FOUNDATION_PORTAL_REVOCATION_RETRY_MAX_ATTEMPTS: "1",
    },
  });
  try {
    const { result: logout, output } = await captureLogs(async () => {
      const response = await logoutRequest(failingOrigin, login.sessionCookie, login.csrfToken);
      await new Promise((resolve) => setTimeout(resolve, 20));
      return response;
    });
    assert.equal(logout.status, 204);
    assert.ok(output.includes("portal.session_revocation.failed"));
    const revocations = await revocationsFor(login.session.session_id);
    assert.equal(revocations[0].state, "FAILED");
    assert.equal(revocations[0].attempts, 1);
    assert.ok(revocations[0].completed_at instanceof Date);
    const after = await storedSession(login.session.session_id);
    assert.equal(after.session_state, "REVOKED");
    assert.equal(after.portal_state, "REVOKED");

    const maintenance = runMaintenance();
    assert.equal(maintenance.status, 0, maintenance.stderr);
    assert.equal(JSON.parse(maintenance.stdout.trim()).processed, 0);
    const terminal = await revocationsFor(login.session.session_id);
    assert.equal(terminal[0].state, "FAILED");
    const stillRevoked = await storedSession(login.session.session_id);
    assert.equal(stillRevoked.session_state, "REVOKED");
    const rejected = await httpRequest({
      port: stack.bff.port,
      path: "/bff/session",
      rawHeaders: [["cookie", login.sessionCookie]],
    });
    assert.equal(rejected.status, 401);
  } finally {
    await failingBff.close();
  }
});
