import assert from "node:assert/strict";
import test, { after, before } from "node:test";

import {
  createPortalDb,
  findSetCookie,
  httpRequest,
  loginPortal,
  makeStateDir,
  pickPort,
  setupPortalFixture,
  startBffInstance,
  startPortalStack,
} from "../support/harness.mjs";

let fixture;
let stack;
let instanceB;
let db;

before(async () => {
  const bffPort = await pickPort();
  fixture = await setupPortalFixture({ bffPort });
  stack = await startPortalStack(fixture, { useProxy: true });
  db = await createPortalDb(fixture);
  const portB = await pickPort();
  instanceB = await startBffInstance(fixture, {
    origin: `http://127.0.0.1:${portB}`,
    port: portB,
    stateDir: makeStateDir(fixture.workdir),
    viewBaseUrl: stack.viewBaseUrl,
  });
});

after(async () => {
  await db?.close();
  await instanceB?.close();
  await stack?.close();
  await fixture?.cleanup();
});

test("two BFF instances share PostgreSQL sessions, last_seen updates, CSRF and signed context calls", async () => {
  const login = await loginPortal(fixture, stack.bffOrigin);
  assert.equal(login.callbackStatus, 302);
  const before = await db.query(
    fixture.data.tenant_id,
    "SELECT last_seen_at FROM foundation_identity.portal_sessions WHERE tenant_id = $1 AND session_id = $2",
    [fixture.data.tenant_id, login.session.session_id],
  );
  await new Promise((resolve) => setTimeout(resolve, 25));
  const sessionOnB = await httpRequest({
    port: instanceB.port,
    path: "/bff/session",
    rawHeaders: [["cookie", login.sessionCookie]],
  });
  assert.equal(sessionOnB.status, 200);
  assert.deepEqual(sessionOnB.json(), login.session);
  const afterSeen = await db.query(
    fixture.data.tenant_id,
    "SELECT last_seen_at FROM foundation_identity.portal_sessions WHERE tenant_id = $1 AND session_id = $2",
    [fixture.data.tenant_id, login.session.session_id],
  );
  assert.ok(afterSeen.rows[0].last_seen_at.getTime() > before.rows[0].last_seen_at.getTime());

  const proxyBefore = stack.proxy.requests.length;
  const viewOnB = await httpRequest({
    port: instanceB.port,
    path: "/bff/api/views/identity",
    rawHeaders: [["cookie", login.sessionCookie]],
  });
  assert.equal(viewOnB.status, 200);
  assert.equal(stack.proxy.requests.length, proxyBefore + 1);

  const refreshOnB = await httpRequest({
    port: instanceB.port,
    method: "POST",
    path: "/bff/session/refresh",
    rawHeaders: [
      ["cookie", login.sessionCookie],
      ["x-portal-csrf", login.csrfToken],
      ["origin", instanceB.origin],
      ["content-type", "application/json"],
    ],
    body: "{}",
  });
  assert.equal(refreshOnB.status, 200);
  assert.equal(refreshOnB.json().csrf_token, login.csrfToken);
  assert.equal(refreshOnB.json().session_id, login.session.session_id);
  const sessionOnA = await httpRequest({
    port: stack.bff.port,
    path: "/bff/session",
    rawHeaders: [["cookie", login.sessionCookie]],
  });
  assert.equal(sessionOnA.status, 200);
  assert.equal(sessionOnA.json().csrf_token, login.csrfToken);

  const logoutOnA = await httpRequest({
    port: stack.bff.port,
    method: "POST",
    path: "/bff/logout",
    rawHeaders: [
      ["cookie", login.sessionCookie],
      ["x-portal-csrf", login.csrfToken],
      ["origin", stack.bffOrigin],
      ["content-type", "application/json"],
    ],
    body: "{}",
  });
  assert.equal(logoutOnA.status, 204);
  const afterLogoutB = await httpRequest({
    port: instanceB.port,
    path: "/bff/session",
    rawHeaders: [["cookie", login.sessionCookie]],
  });
  assert.equal(afterLogoutB.status, 401);
  assert.ok(findSetCookie(afterLogoutB.setCookies, "__Host-portal_session") !== null);
  const viewAfterLogoutB = await httpRequest({
    port: instanceB.port,
    path: "/bff/api/views/identity",
    rawHeaders: [["cookie", login.sessionCookie]],
  });
  assert.equal(viewAfterLogoutB.status, 401);
  assert.equal(stack.proxy.requests.length, proxyBefore + 1);
});

test("external session revocation and identity epoch changes reject both instances immediately", async () => {
  const login = await loginPortal(fixture, stack.bffOrigin);
  assert.equal(login.callbackStatus, 302);
  await db.query(
    fixture.data.tenant_id,
    `UPDATE foundation_identity.sessions
        SET state = 'REVOKED', session_epoch = session_epoch + 1, revision = revision + 1,
            revoked_at = clock_timestamp(), updated_at = clock_timestamp()
      WHERE tenant_id = $1 AND session_id = $2`,
    [fixture.data.tenant_id, login.session.session_id],
  );
  for (const instance of [stack.bff, instanceB]) {
    const response = await httpRequest({
      port: instance.port,
      path: "/bff/session",
      rawHeaders: [["cookie", login.sessionCookie]],
    });
    assert.equal(response.status, 401);
    assert.ok(findSetCookie(response.setCookies, "__Host-portal_session") !== null);
  }

  const secondLogin = await loginPortal(fixture, stack.bffOrigin);
  assert.equal(secondLogin.callbackStatus, 302);
  const epochBefore = Number(secondLogin.session.identity_epoch);
  const mutated = await fixture.identityOp("disable-org-unit");
  assert.equal(Number(mutated.identity_epoch), epochBefore + 1);
  const proxyBefore = stack.proxy.requests.length;
  for (const instance of [stack.bff, instanceB]) {
    const response = await httpRequest({
      port: instance.port,
      path: "/bff/api/views/identity",
      rawHeaders: [["cookie", secondLogin.sessionCookie]],
    });
    assert.equal(response.status, 401);
    assert.ok(findSetCookie(response.setCookies, "__Host-portal_session") !== null);
  }
  assert.equal(stack.proxy.requests.length, proxyBefore);
});
