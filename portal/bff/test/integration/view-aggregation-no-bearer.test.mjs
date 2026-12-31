import assert from "node:assert/strict";
import test, { after, before } from "node:test";

import {
  REPO_ROOT,
  createPortalDb,
  decodeJwsPayload,
  headerValueOf,
  httpRequest,
  loginPortal,
  makeStateDir,
  pickPort,
  readSecretFile,
  scanStrings,
  setupPortalFixture,
  startBffInstance,
  startLoopbackServer,
  startPortalStack,
} from "../support/harness.mjs";

void REPO_ROOT;

let fixture;
let stack;
let db;
let login;
let sessionTokens;

before(async () => {
  const bffPort = await pickPort();
  fixture = await setupPortalFixture({ bffPort });
  stack = await startPortalStack(fixture, { useProxy: true });
  db = await createPortalDb(fixture);
  login = await loginPortal(fixture, stack.bffOrigin, { returnTo: "/workspace" });
  assert.equal(login.callbackStatus, 302);
  const rows = await db.query(
    fixture.data.tenant_id,
    "SELECT id_token, access_token, refresh_token FROM foundation_identity.portal_sessions WHERE session_id = $1",
    [login.session.session_id],
  );
  sessionTokens = rows.rows[0];
});

after(async () => {
  await db?.close();
  await stack?.close();
  await fixture?.cleanup();
});

function headersMap(rawHeaders) {
  const map = new Map();
  for (let index = 0; index < rawHeaders.length; index += 2) {
    const name = rawHeaders[index].toLowerCase();
    map.set(name, [...(map.get(name) ?? []), rawHeaders[index + 1]]);
  }
  return map;
}

function contextEnvelopes(requests) {
  return requests.map((request) => {
    const map = headersMap(request.rawHeaders);
    const values = map.get("omni-foundation-context") ?? [];
    assert.equal(values.length, 1);
    return { payload: decodeJwsPayload(values[0]), headers: map, envelope: values[0] };
  });
}

test("overview aggregates two independent signed calls with distinct jti, traceparent and replay rows", async () => {
  const proxyBefore = stack.proxy.requests.length;
  const replayRowsBefore = await db.query(
    fixture.data.tenant_id,
    "SELECT count(*)::int AS count FROM foundation_identity.portal_replay_records WHERE tenant_id = $1",
    [fixture.data.tenant_id],
  );
  const first = await httpRequest({
    port: stack.bff.port,
    path: "/bff/api/views/overview",
    rawHeaders: [["cookie", login.sessionCookie]],
  });
  assert.equal(first.status, 200);
  assert.equal(first.headers.get("cache-control"), "no-store");
  assert.equal(first.headers.has("access-control-allow-origin"), false);
  const firstBody = first.json();
  assert.deepEqual(Object.keys(firstBody).sort(), ["identity", "organization"]);
  assert.equal(stack.proxy.requests.length, proxyBefore + 2);
  const firstCalls = contextEnvelopes(stack.proxy.requests.slice(proxyBefore));
  assert.deepEqual(firstCalls.map((call) => stack.proxy.requests[proxyBefore + firstCalls.indexOf(call)].url), ["/views/identity", "/views/organization"]);
  assert.equal(firstCalls[0].payload.request_binding.uri, `${stack.viewBaseUrl}/views/identity`);
  assert.equal(firstCalls[1].payload.request_binding.uri, `${stack.viewBaseUrl}/views/organization`);
  assert.notEqual(firstCalls[0].payload.jti, firstCalls[1].payload.jti);
  assert.notEqual(firstCalls[0].payload.traceparent, firstCalls[1].payload.traceparent);
  assert.notEqual(firstCalls[0].payload.request_binding.operation_digest, firstCalls[1].payload.request_binding.operation_digest);

  const second = await httpRequest({
    port: stack.bff.port,
    path: "/bff/api/views/overview",
    rawHeaders: [["cookie", login.sessionCookie]],
  });
  assert.equal(second.status, 200);
  const secondBody = second.json();
  const { execution_context_digest: firstExecutionDigest, ...firstStableIdentity } = firstBody.identity;
  const { execution_context_digest: secondExecutionDigest, ...secondStableIdentity } = secondBody.identity;
  assert.match(firstExecutionDigest, /^sha256:[0-9a-f]{64}$/);
  assert.match(secondExecutionDigest, /^sha256:[0-9a-f]{64}$/);
  assert.notEqual(firstExecutionDigest, secondExecutionDigest);
  assert.deepEqual(secondStableIdentity, firstStableIdentity);
  assert.deepEqual(secondBody.organization, firstBody.organization);
  assert.equal(stack.proxy.requests.length, proxyBefore + 4);
  const allCalls = contextEnvelopes(stack.proxy.requests.slice(proxyBefore));
  const jtis = allCalls.map((call) => call.payload.jti);
  assert.equal(new Set(jtis).size, 4);
  const replayRowsAfter = await db.query(
    fixture.data.tenant_id,
    "SELECT count(*)::int AS count FROM foundation_identity.portal_replay_records WHERE tenant_id = $1",
    [fixture.data.tenant_id],
  );
  assert.equal(replayRowsAfter.rows[0].count, replayRowsBefore.rows[0].count + 4);

  for (const call of allCalls) {
    assert.equal(call.headers.has("cookie"), false);
    assert.equal(call.headers.has("authorization"), false);
    assert.equal(call.headers.has("proxy-authorization"), false);
    assert.deepEqual(call.headers.get("accept"), ["application/json"]);
    assert.equal(call.headers.get("traceparent")[0], call.payload.traceparent);
  }

  const secretValues = [
    sessionTokens.id_token,
    sessionTokens.access_token,
    sessionTokens.refresh_token,
    readSecretFile(fixture.data.client_secret_file),
    readSecretFile(fixture.data.user_password_file),
    login.sessionCookie.split("=", 2)[1],
    login.csrfToken,
  ];
  assert.deepEqual(scanStrings([first.text(), second.text()], secretValues), []);
  assert.deepEqual(
    scanStrings(allCalls.map((call) => JSON.stringify(call.headers)), secretValues),
    [],
  );
  assert.equal(first.text().includes("Bearer"), false);
  assert.equal(firstBody.identity.session.state, "ACTIVE");
  assert.equal(firstBody.organization.tenant_id, fixture.data.tenant_id);
  assert.equal(firstBody.organization.org_units.length, 1);
});

test("closed view whitelist rejects unknown, traversal, encoded and non-GET routes without upstream calls", async () => {
  const proxyBefore = stack.proxy.requests.length;
  const paths = [
    "/bff/api/views/identity/",
    "/bff/api/views/identity/../organization",
    "/bff/api/views/identity/%2e%2e/organization",
    "/bff/api/views/identity%2f..%2forganization",
    "/bff/api/views/overview/extra",
    "/bff/api/views/unknown",
    "/bff/api/views",
    "/bff/api/views/",
    "/bff//api/views/identity",
    "/bff/api/views/identity//",
    "/bff/%2e%2e/bff/api/views/identity",
    "/admin/views",
    "/bff/unknown",
  ];
  for (const requestPath of paths) {
    const response = await httpRequest({
      port: stack.bff.port,
      path: requestPath,
      rawHeaders: [["cookie", login.sessionCookie]],
    });
    assert.equal(response.status, 404, requestPath);
    assert.equal(response.json().error_code, "not_found", requestPath);
    assert.equal(response.headers.has("access-control-allow-origin"), false, requestPath);
  }
  for (const method of ["POST", "PUT", "DELETE", "PATCH"]) {
    const response = await httpRequest({
      port: stack.bff.port,
      method,
      path: "/bff/api/views/identity",
      rawHeaders: [["cookie", login.sessionCookie], ["content-type", "application/json"]],
      body: "{}",
    });
    assert.equal(response.status, 405, method);
    assert.equal(response.json().error_code, "method_not_allowed", method);
  }
  assert.equal(stack.proxy.requests.length, proxyBefore);

  const crossOriginRead = await httpRequest({
    port: stack.bff.port,
    path: "/bff/api/views/identity",
    rawHeaders: [["cookie", login.sessionCookie], ["origin", "http://evil.example"]],
  });
  assert.equal(crossOriginRead.status, 200);
  assert.equal(crossOriginRead.headers.has("access-control-allow-origin"), false);
  assert.equal(crossOriginRead.headers.has("access-control-allow-credentials"), false);
});

test("login, callback, session, views and structured logs never expose bearer material or secrets", async () => {
  const originalWrite = process.stdout.write.bind(process.stdout);
  const chunks = [];
  process.stdout.write = (chunk, encoding, callback) => {
    chunks.push(String(chunk));
    if (typeof encoding === "function") encoding();
    else if (typeof callback === "function") callback();
    return true;
  };
  let freshLogin;
  let sessionResponse;
  let viewsResponse;
  try {
    freshLogin = await loginPortal(fixture, stack.bffOrigin, { returnTo: "/workspace?tab=1" });
    sessionResponse = await httpRequest({
      port: stack.bff.port,
      path: "/bff/session",
      rawHeaders: [["cookie", freshLogin.sessionCookie]],
    });
    viewsResponse = await httpRequest({
      port: stack.bff.port,
      path: "/bff/api/views/overview",
      rawHeaders: [["cookie", freshLogin.sessionCookie]],
    });
    await new Promise((resolve) => setTimeout(resolve, 20));
  } finally {
    process.stdout.write = originalWrite;
  }
  assert.equal(freshLogin.callbackStatus, 302);
  assert.equal(freshLogin.callbackLocation, "/workspace?tab=1");
  assert.equal(freshLogin.callback.text().includes("code"), false);
  const loginLocation = headerValueOf(freshLogin.login.response.headers, "location");
  assert.ok(typeof loginLocation === "string");
  assert.equal(loginLocation.includes("token"), false);
  assert.equal(loginLocation.includes("code="), false);
  assert.equal(new URL(loginLocation).searchParams.get("code_challenge_method"), "S256");
  assert.equal(sessionResponse.status, 200);
  assert.equal(viewsResponse.status, 200);

  const tokens = await db.query(
    fixture.data.tenant_id,
    "SELECT id_token, access_token, refresh_token FROM foundation_identity.portal_sessions WHERE session_id = $1",
    [freshLogin.session.session_id],
  );
  const tokenSecrets = [
    tokens.rows[0].id_token,
    tokens.rows[0].access_token,
    tokens.rows[0].refresh_token,
    readSecretFile(fixture.data.client_secret_file),
    readSecretFile(fixture.data.user_password_file),
  ];
  const secrets = [
    ...tokenSecrets,
    freshLogin.sessionCookie.split("=", 2)[1],
    freshLogin.csrfToken,
  ];
  const surfaces = [
    JSON.stringify(freshLogin.login.response.setCookies),
    loginLocation,
    freshLogin.callbackLocation,
    JSON.stringify(freshLogin.callback.setCookies),
    freshLogin.callback.text(),
    sessionResponse.text(),
    JSON.stringify(Object.fromEntries(sessionResponse.headers)),
    viewsResponse.text(),
    JSON.stringify(Object.fromEntries(viewsResponse.headers)),
  ];
  assert.deepEqual(scanStrings(surfaces, tokenSecrets), []);
  assert.equal(sessionResponse.text().includes("Bearer"), false);
  assert.equal(viewsResponse.text().includes("Bearer"), false);
  const logOutput = chunks.join("");
  assert.ok(logOutput.includes("portal.bff.request"));
  assert.ok(logOutput.includes("portal.view_api.request"));
  assert.deepEqual(scanStrings(logOutput, secrets), []);
  const logLines = logOutput.split("\n").filter((line) => line.startsWith("{"));
  for (const line of logLines) {
    const event = JSON.parse(line);
    assert.ok(["portal.bff.request", "portal.view_api.request"].includes(event.event));
    assert.equal(Object.hasOwn(event, "token"), false);
    assert.equal(Object.hasOwn(event, "cookie"), false);
    assert.equal(Object.hasOwn(event, "authorization"), false);
  }
});

test("injected fields from an upstream organization view are trimmed before returning to the browser", async () => {
  const injected = {
    tenant_id: fixture.data.tenant_id,
    org_units: [
      {
        org_unit_id: fixture.data.org_unit_id,
        state: "ACTIVE",
        revision: "1",
        injected: "SECRET_ORG_FIELD",
        secret: "DROP_ME",
      },
    ],
    token: "INJECTED_ORG_TOKEN",
    extra: true,
  };
  const upstream = await startLoopbackServer((request, response) => {
    response.writeHead(200, { "content-type": "application/json" });
    response.end(JSON.stringify({ view: injected }));
  });
  const port = await pickPort();
  const origin = `http://127.0.0.1:${port}`;
  let bff;
  try {
    bff = await startBffInstance(fixture, {
      origin,
      port,
      stateDir: makeStateDir(fixture.workdir),
      viewBaseUrl: upstream.origin,
    });
    const response = await httpRequest({
      port,
      path: "/bff/api/views/organization",
      rawHeaders: [["cookie", login.sessionCookie]],
    });
    assert.equal(response.status, 200);
    assert.equal(response.text().includes("SECRET_ORG_FIELD"), false);
    assert.equal(response.text().includes("DROP_ME"), false);
    assert.equal(response.text().includes("INJECTED_ORG_TOKEN"), false);
    const body = response.json();
    assert.deepEqual(body, {
      view: {
        tenant_id: fixture.data.tenant_id,
        org_units: [
          {
            org_unit_id: fixture.data.org_unit_id,
            state: "ACTIVE",
            revision: "1",
          },
        ],
      },
    });
  } finally {
    await bff?.close();
    await upstream.close();
  }
});
