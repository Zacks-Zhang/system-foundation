import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign as cryptoSign } from "node:crypto";
import { readFileSync } from "node:fs";
import test, { after, before } from "node:test";

import {
  HttpBody,
  canonicalize,
  httpBodyDigest,
  requestBindingDigest,
  semanticHeadersDigest,
  signContextEnvelope,
  trustRootDigest,
  validateTrustBundle,
  verifyRequestBinding,
} from "@foundation/sdk-core";
import {
  ActorAssertionCredential,
  ActorAssertionExpectation,
  Cancellation,
  ContextFactory,
  ContextVerifyExpectation,
  ContractError,
  Deadline,
  VerifiedContextMaterial,
} from "@foundation/sdk-node";

import {
  buildPortalActorAssertion,
  buildPortalAuthorizationScope,
  buildPortalRequestBinding,
  resolvePortalMaterial,
} from "../../dist/context-call.js";
import {
  SESSION_HANDLE_DOMAIN,
  domainDigestText,
  generateTraceparent,
} from "../../dist/security.js";
import { loadSessionContext } from "../../dist/store.js";
import {
  createPortalDb,
  decodeJwsPayload,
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

let fixture;
let stack;
let db;
let login;
let sessionContext;
let workloadPrivateJwk;

before(async () => {
  const bffPort = await pickPort();
  fixture = await setupPortalFixture({ bffPort });
  stack = await startPortalStack(fixture, { useProxy: true, secondView: true });
  db = await createPortalDb(fixture);
  login = await loginPortal(fixture, stack.bffOrigin, { returnTo: "/" });
  assert.equal(login.callbackStatus, 302);
  sessionContext = await currentSession(login.sessionCookie);
  workloadPrivateJwk = JSON.parse(readFileSync(fixture.data.workload_key_file, "utf8"));
});

after(async () => {
  await db?.close();
  await stack?.close();
  await fixture?.cleanup();
});

async function currentSession(sessionCookie) {
  const app = stack.bff.running.app;
  const handle = sessionCookie.split("=", 2)[1];
  return loadSessionContext(
    app.db,
    app.mappingConfig,
    domainDigestText(SESSION_HANDLE_DOMAIN, handle),
    {
      idleSeconds: app.config.lifecycle.sessionIdleSeconds,
      touch: true,
      now: app.runtime.clock.now(),
    },
  );
}

async function makeEnvelope(viewId, options = {}) {
  const app = stack.bff.running.app;
  const config = app.config;
  const effectiveNow = options.now ?? new Date();
  const ttlSeconds = options.ttlSeconds ?? 30;
  const requestId = `req_${"a".repeat(32)}`;
  const materialResolution = await resolvePortalMaterial(app.bffRuntime, effectiveNow);
  const assertion = buildPortalActorAssertion({
    config,
    session: options.session ?? sessionContext,
    actorKey: app.actorKey,
    requestId,
    effectiveNow,
  });
  const deadline = Deadline.fromTimeoutMs(5000, { monotonicNowNs: app.runtime.clock.monotonic() });
  const cancellation = new Cancellation();
  const identity = await app.verifier.verify(
    ActorAssertionCredential.fromObject(assertion),
    new ActorAssertionExpectation({
      expectedIssuer: config.foundation.actorIssuer,
      expectedAudiences: [config.foundation.apiAudience],
      effectiveNow,
      trustMaterial: materialResolution.trustMaterial,
      sourceRequestId: requestId,
    }),
    { deadline, cancellation },
  );
  const scope = buildPortalAuthorizationScope({
    viewId,
    material: materialResolution.material,
    effectiveNow,
    ttlSeconds,
  });
  const { binding, uri } = buildPortalRequestBinding({
    viewId,
    viewApiBaseUrl: config.foundation.viewApiBaseUrl,
    operationDigest: String(scope.operation_digest),
  });
  const traceparent = generateTraceparent();
  const factory = new ContextFactory({
    config: app.runtime.config,
    signingKey: app.runtime.signingKey,
    materialSource: { currentMaterial: () => materialResolution.material },
  });
  const envelope = await factory.create(identity, identity.actorContext, scope, binding, {
    audience: config.foundation.apiAudience,
    ttl: ttlSeconds,
    traceparent,
    deadline,
    cancellation,
  });
  const payload = decodeJwsPayload(envelope);
  return { envelope, payload, scope, binding, uri, traceparent, jti: payload.jti };
}

function resign(payload) {
  return signContextEnvelope(payload, {
    privateKeyJwk: workloadPrivateJwk,
    kid: fixture.data.workload_kid,
  });
}

function apiHeaders(envelope, traceparent, extra = []) {
  const headers = [];
  if (envelope !== null) headers.push(["omni-foundation-context", envelope]);
  if (traceparent !== null && traceparent !== undefined) headers.push(["traceparent", traceparent]);
  headers.push(["accept", "application/json"]);
  return [...headers, ...extra];
}

function apiRequest({
  viewId = "identity",
  envelope,
  traceparent,
  contextId = null,
  extraHeaders = [],
  method = "GET",
  pathSuffix = "",
  target = "a",
  body = null,
}) {
  const rawHeaders = apiHeaders(envelope, traceparent, extraHeaders);
  if (contextId !== null) rawHeaders.push(["omni-foundation-context-id", contextId]);
  if (target === "b") rawHeaders.push(["x-test-view-instance", "b"]);
  return httpRequest({
    port: stack.proxy.port,
    method,
    path: `/views/${viewId}${pathSuffix}`,
    rawHeaders,
    body,
  });
}

async function replayCount() {
  const result = await db.query(
    fixture.data.tenant_id,
    "SELECT count(*)::int AS count FROM foundation_identity.portal_replay_records WHERE tenant_id = $1 AND namespace = 'context_envelope_jti'",
    [fixture.data.tenant_id],
  );
  return result.rows[0].count;
}

test("BFF identity, organization and overview calls sign and bind contexts without exposing bearer material", async () => {
  const proxyBefore = stack.proxy.requests.length;
  const replayBefore = await replayCount();
  const identityResponse = await httpRequest({
    port: stack.bff.port,
    path: "/bff/api/views/identity",
    rawHeaders: [["cookie", login.sessionCookie]],
  });
  assert.equal(identityResponse.status, 200);
  assert.equal(identityResponse.headers.get("cache-control"), "no-store");
  assert.equal(identityResponse.headers.has("access-control-allow-origin"), false);
  const identityBody = identityResponse.json();
  assert.deepEqual(Object.keys(identityBody).sort(), ["session", "view"]);
  assert.equal("csrf_token" in identityBody.session, false);
  assert.equal(identityBody.session.session_id, login.session.session_id);
  assert.deepEqual(Object.keys(identityBody.view).sort(), [
    "caller_id",
    "execution_context_digest",
    "identity_epoch",
    "identity_revision",
    "membership_id",
    "org_unit_ids",
    "principal_digest",
    "session",
    "tenant_id",
    "user_id",
  ]);
  assert.equal(identityBody.view.tenant_id, fixture.data.tenant_id);
  assert.equal(identityBody.view.caller_id, fixture.data.caller_id);
  assert.equal(identityBody.view.user_id, fixture.data.user_id);
  assert.equal(identityBody.view.membership_id, fixture.data.membership_id);
  assert.deepEqual(identityBody.view.org_unit_ids, [fixture.data.org_unit_id]);
  assert.equal(identityBody.view.session.session_id, login.session.session_id);
  assert.equal(identityBody.view.session.state, "ACTIVE");

  assert.equal(stack.proxy.requests.length, proxyBefore + 1);
  const captured = stack.proxy.requests[proxyBefore];
  assert.equal(captured.method, "GET");
  assert.equal(captured.url, "/views/identity");
  const capturedHeaders = new Map();
  for (let index = 0; index < captured.rawHeaders.length; index += 2) {
    const name = captured.rawHeaders[index].toLowerCase();
    capturedHeaders.set(name, [...(capturedHeaders.get(name) ?? []), captured.rawHeaders[index + 1]]);
  }
  assert.equal(capturedHeaders.get("omni-foundation-context").length, 1);
  assert.equal(capturedHeaders.get("traceparent").length, 1);
  assert.equal(capturedHeaders.has("cookie"), false);
  assert.equal(capturedHeaders.has("authorization"), false);
  assert.deepEqual(capturedHeaders.get("accept"), ["application/json"]);
  assert.match(capturedHeaders.get("x-request-id")[0], /^[a-z][a-z0-9_-]{0,127}$/);
  const envelope = capturedHeaders.get("omni-foundation-context")[0];
  const payload = decodeJwsPayload(envelope);
  assert.equal(payload.schema, "omni.foundation.context-envelope.v1");
  assert.equal(payload.iss, fixture.data.workload_issuer);
  assert.equal(payload.sub, fixture.data.workload_id);
  assert.equal(payload.aud, fixture.data.api_audience);
  assert.equal(payload.hop, 0);
  assert.equal(payload.fence_epoch, null);
  assert.equal(payload.parent_envelope_digest, null);
  assert.match(payload.assertion_digest, /^sha256:[0-9a-f]{64}$/);
  assert.equal(payload.policy_revision, "1");
  assert.equal(payload.trust_revision, "1");
  assert.equal(payload.identity_revision, identityBody.view.identity_revision);
  assert.equal(payload.actor.execution.identity_revision, identityBody.view.identity_revision);
  assert.equal(payload.actor.execution.identity_epoch, identityBody.view.identity_epoch);
  assert.equal(payload.traceparent, capturedHeaders.get("traceparent")[0]);
  assert.match(payload.jti, /^jti_[0-9a-f]{32}$/);
  assert.equal(payload.actor.principal_digest, identityBody.view.principal_digest);
  assert.deepEqual(payload.actor.execution.session, {
    session_id: login.session.session_id,
    session_epoch: login.session.session_epoch,
    session_revision: login.session.session_revision,
    state: "ACTIVE",
  });
  assert.deepEqual(payload.actor.execution.assertion_reference, {
    actor_issuer: fixture.data.actor_issuer,
    actor_issuer_key_thumbprint: payload.actor.execution.assertion_reference.actor_issuer_key_thumbprint,
    assertion_digest: payload.assertion_digest,
  });
  assert.match(payload.actor.execution.assertion_reference.actor_issuer_key_thumbprint, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(payload.authorization_scope.action, "urn:omni:action:foundation.portal:view.read");
  assert.equal(payload.authorization_scope.resource.resource_type, "urn:omni:resource:foundation.portal:view");
  assert.deepEqual(payload.authorization_scope.resource.selector, { kind: "COLLECTION", resource_instance_digest: null });
  assert.equal(payload.authorization_scope.effective_freshness_class, "LOCAL_READ");
  assert.equal(payload.authorization_scope.approval_required, false);
  assert.equal(payload.authorization_scope.parent_scope_digest, null);
  assert.equal(payload.authorization_scope.data_scope, null);
  assert.equal(payload.authorization_scope.field_projection, null);
  assert.equal(payload.request_binding.method, "GET");
  assert.equal(payload.request_binding.uri, `${stack.viewBaseUrl}/views/identity`);
  assert.equal(payload.request_binding.body_digest, httpBodyDigest(new Uint8Array(0)));
  assert.equal(
    payload.request_binding.semantic_headers_digest,
    semanticHeadersDigest({ accept: ["application/json"] }),
  );
  assert.equal(payload.request_binding.operation_digest, payload.authorization_scope.operation_digest);
  assert.equal(requestBindingDigest(payload.request_binding), verifyRequestBinding(payload.request_binding, {
    method: "GET",
    uri: `${stack.viewBaseUrl}/views/identity`,
    body: HttpBody.create(new Uint8Array(0), null),
    semanticHeaders: { accept: ["application/json"] },
    operationDigest: payload.authorization_scope.operation_digest,
  }));
  assert.equal(await replayCount(), replayBefore + 1);

  const organizationResponse = await httpRequest({
    port: stack.bff.port,
    path: "/bff/api/views/organization",
    rawHeaders: [["cookie", login.sessionCookie]],
  });
  assert.equal(organizationResponse.status, 200);
  assert.deepEqual(Object.keys(organizationResponse.json()), ["view"]);
  assert.deepEqual(organizationResponse.json().view, {
    tenant_id: fixture.data.tenant_id,
    org_units: [{ org_unit_id: fixture.data.org_unit_id, state: "ACTIVE", revision: "1" }],
  });
  assert.equal(stack.proxy.requests.length, proxyBefore + 2);
  const orgPayload = decodeJwsPayload(
    stack.proxy.requests[proxyBefore + 1].rawHeaders[
      stack.proxy.requests[proxyBefore + 1].rawHeaders.findIndex((value) => value.toLowerCase() === "omni-foundation-context") + 1
    ],
  );
  assert.equal(orgPayload.request_binding.uri, `${stack.viewBaseUrl}/views/organization`);
  assert.notEqual(orgPayload.jti, payload.jti);
  assert.notEqual(orgPayload.authorization_scope.operation_digest, payload.authorization_scope.operation_digest);
  assert.equal(await replayCount(), replayBefore + 2);

  const overview = await httpRequest({
    port: stack.bff.port,
    path: "/bff/api/views/overview",
    rawHeaders: [["cookie", login.sessionCookie]],
  });
  assert.equal(overview.status, 200);
  const overviewBody = overview.json();
  assert.deepEqual(Object.keys(overviewBody).sort(), ["identity", "organization"]);
  const { execution_context_digest: identityExecutionDigest, ...identityStableView } = identityBody.view;
  const { execution_context_digest: overviewExecutionDigest, ...overviewStableIdentity } = overviewBody.identity;
  assert.match(identityExecutionDigest, /^sha256:[0-9a-f]{64}$/);
  assert.match(overviewExecutionDigest, /^sha256:[0-9a-f]{64}$/);
  assert.notEqual(identityExecutionDigest, overviewExecutionDigest);
  assert.deepEqual(overviewStableIdentity, identityStableView);
  assert.deepEqual(overviewBody.organization, organizationResponse.json().view);
  assert.equal(stack.proxy.requests.length, proxyBefore + 4);
  assert.equal(await replayCount(), replayBefore + 4);
  const overviewJtis = stack.proxy.requests.slice(proxyBefore + 2).map((request) => {
    const index = request.rawHeaders.findIndex((value) => value.toLowerCase() === "omni-foundation-context");
    return decodeJwsPayload(request.rawHeaders[index + 1]).jti;
  });
  assert.equal(new Set(overviewJtis).size, 2);
  assert.equal(overviewJtis.includes(payload.jti), false);

  const tokens = await db.query(
    fixture.data.tenant_id,
    "SELECT id_token, access_token, refresh_token FROM foundation_identity.portal_sessions WHERE session_id = $1",
    [login.session.session_id],
  );
  const secretValues = [
    tokens.rows[0].id_token,
    tokens.rows[0].access_token,
    tokens.rows[0].refresh_token,
    readSecretFile(fixture.data.client_secret_file),
    readSecretFile(fixture.data.user_password_file),
  ];
  const surfaces = [
    identityResponse.text(),
    organizationResponse.text(),
    overview.text(),
    JSON.stringify(stack.proxy.requests.map((request) => request.rawHeaders)),
  ];
  assert.deepEqual(scanStrings(surfaces, secretValues), []);
  assert.equal(identityResponse.text().includes("Bearer"), false);
});

test("BFF upstream failures map to 502 and injected upstream fields are trimmed", async () => {
  const wrongDomainBody = JSON.stringify({ view: { tenant_id: "x" } });
  const cases = [
    ["redirect", (request, response) => {
      response.writeHead(302, { location: "/elsewhere" });
      response.end();
    }, {}],
    ["non-200", (request, response) => {
      response.writeHead(500, { "content-type": "application/json" });
      response.end(JSON.stringify({ secret: "UPSTREAM_BODY_SECRET", error: "boom" }));
    }, {}],
    ["non-json type", (request, response) => {
      response.writeHead(200, { "content-type": "text/plain" });
      response.end(wrongDomainBody);
    }, {}],
    ["malformed json", (request, response) => {
      response.writeHead(200, { "content-type": "application/json" });
      response.end("{");
    }, {}],
    ["oversized", (request, response) => {
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JSON.stringify({ view: { pad: "x".repeat(4000) } }));
    }, { FOUNDATION_PORTAL_MAX_RESPONSE_BYTES: "1024" }],
    ["timeout", (request, response) => {
      setTimeout(() => {
        response.writeHead(200, { "content-type": "application/json" });
        response.end(wrongDomainBody);
      }, 400);
    }, { FOUNDATION_PORTAL_UPSTREAM_TIMEOUT_MS: "150" }],
  ];
  for (const [label, handler, overrides] of cases) {
    const upstream = await startLoopbackServer(handler);
    const port = await pickPort();
    const origin = `http://127.0.0.1:${port}`;
    let bff;
    try {
      bff = await startBffInstance(fixture, {
        origin,
        port,
        stateDir: makeStateDir(fixture.workdir),
        viewBaseUrl: upstream.origin,
        overrides,
      });
      const response = await httpRequest({
        port,
        path: "/bff/api/views/identity",
        rawHeaders: [["cookie", login.sessionCookie]],
      });
      assert.equal(response.status, 502, label);
      assert.equal(response.json().error_code, "upstream_failed", label);
      assert.equal(response.text().includes("UPSTREAM_BODY_SECRET"), false, label);
      assert.equal(response.headers.has("access-control-allow-origin"), false, label);
    } finally {
      await bff?.close();
      await upstream.close();
    }
  }

  const injectedView = {
    tenant_id: fixture.data.tenant_id,
    caller_id: fixture.data.caller_id,
    user_id: fixture.data.user_id,
    membership_id: fixture.data.membership_id,
    org_unit_ids: [fixture.data.org_unit_id],
    principal_digest: "sha256:" + "a".repeat(64),
    execution_context_digest: "sha256:" + "b".repeat(64),
    session: {
      session_id: login.session.session_id,
      session_epoch: login.session.session_epoch,
      session_revision: login.session.session_revision,
      state: "ACTIVE",
    },
    identity_revision: login.session.identity_revision,
    identity_epoch: login.session.identity_epoch,
    token: "INJECTED_SECRET_TOKEN",
    injected_nested: { access_token: "NESTED_SECRET" },
    extra: "drop-me",
  };
  const injector = await startLoopbackServer((request, response) => {
    response.writeHead(200, { "content-type": "application/json" });
    response.end(JSON.stringify({ view: injectedView }));
  });
  const port = await pickPort();
  const origin = `http://127.0.0.1:${port}`;
  let bff;
  try {
    bff = await startBffInstance(fixture, {
      origin,
      port,
      stateDir: makeStateDir(fixture.workdir),
      viewBaseUrl: injector.origin,
    });
    const response = await httpRequest({
      port,
      path: "/bff/api/views/identity",
      rawHeaders: [["cookie", login.sessionCookie]],
    });
    assert.equal(response.status, 200);
    const body = response.json();
    assert.deepEqual(Object.keys(body.view).sort(), [
      "caller_id",
      "execution_context_digest",
      "identity_epoch",
      "identity_revision",
      "membership_id",
      "org_unit_ids",
      "principal_digest",
      "session",
      "tenant_id",
      "user_id",
    ]);
    assert.equal(response.text().includes("INJECTED_SECRET_TOKEN"), false);
    assert.equal(response.text().includes("NESTED_SECRET"), false);
    assert.equal(response.text().includes("drop-me"), false);
  } finally {
    await bff?.close();
    await injector.close();
  }
});

test("View API rejects missing, malformed, misbound, mis-issued, expired and replayed contexts", async () => {
  const noContext = await apiRequest({ envelope: null, traceparent: generateTraceparent() });
  assert.equal(noContext.status, 401);
  assert.equal(noContext.json().error_code, "context_missing");
  const fakeTraceparent = generateTraceparent();
  const duplicateContext = await httpRequest({
    port: stack.proxy.port,
    path: "/views/identity",
    rawHeaders: [
      ["omni-foundation-context", "a.b.c"],
      ["omni-foundation-context", "d.e.f"],
      ["traceparent", fakeTraceparent],
      ["accept", "application/json"],
    ],
  });
  assert.equal(duplicateContext.status, 401);
  const malformed = await apiRequest({ envelope: "not-a-jws", traceparent: fakeTraceparent });
  assert.equal(malformed.status, 401);

  const genuine = await makeEnvelope("identity");
  const direct = await apiRequest({ envelope: genuine.envelope, traceparent: genuine.traceparent });
  assert.equal(direct.status, 200);
  assert.deepEqual(Object.keys(direct.json()), ["view"]);
  assert.equal(direct.headers.get("cache-control"), "no-store");
  assert.equal(direct.headers.has("access-control-allow-origin"), false);
  const replayAfterFirst = await replayCount();
  const replay = await apiRequest({ envelope: genuine.envelope, traceparent: genuine.traceparent });
  assert.equal(replay.status, 409);
  assert.equal(replay.json().error_code, "replay_detected");
  assert.equal(await replayCount(), replayAfterFirst);

  const crossInstance = await makeEnvelope("identity");
  const firstInstance = await apiRequest({ envelope: crossInstance.envelope, traceparent: crossInstance.traceparent });
  assert.equal(firstInstance.status, 200);
  const secondInstance = await apiRequest({
    envelope: crossInstance.envelope,
    traceparent: crossInstance.traceparent,
    target: "b",
  });
  assert.equal(secondInstance.status, 409);
  assert.equal(secondInstance.json().error_code, "replay_detected");

  const identityEnvelope = await makeEnvelope("identity");
  const consumedIdentity = await apiRequest({
    envelope: identityEnvelope.envelope,
    traceparent: identityEnvelope.traceparent,
  });
  assert.equal(consumedIdentity.status, 200);
  const organizationEnvelope = await makeEnvelope("organization");
  const reusedJti = structuredClone(organizationEnvelope.payload);
  reusedJti.jti = identityEnvelope.jti;
  const conflict = await apiRequest({
    viewId: "organization",
    envelope: resign(reusedJti),
    traceparent: "",
    extraHeaders: [],
  });
  assert.equal(conflict.status, 401, "traceparent is required and mismatches without the signed value");
  const conflictWithTrace = await apiRequest({
    viewId: "organization",
    envelope: resign(reusedJti),
    traceparent: organizationEnvelope.traceparent,
  });
  assert.equal(conflictWithTrace.status, 409);
  assert.equal(conflictWithTrace.json().error_code, "replay_conflict");

  const idHeaderEnvelope = await makeEnvelope("identity");
  const wrongContextId = await apiRequest({
    envelope: idHeaderEnvelope.envelope,
    traceparent: idHeaderEnvelope.traceparent,
    contextId: "jti_wrong",
  });
  assert.equal(wrongContextId.status, 401);
  assert.equal(wrongContextId.json().error_code, "context_invalid");
  const matchingContextId = await apiRequest({
    envelope: idHeaderEnvelope.envelope,
    traceparent: idHeaderEnvelope.traceparent,
    contextId: idHeaderEnvelope.jti,
  });
  assert.equal(matchingContextId.status, 200);
  const wrongTraceparent = await apiRequest({
    envelope: idHeaderEnvelope.envelope,
    traceparent: generateTraceparent(),
  });
  assert.equal(wrongTraceparent.status, 401);
  const missingTraceparent = await apiRequest({ envelope: idHeaderEnvelope.envelope, traceparent: null });
  assert.equal(missingTraceparent.status, 401);
  const duplicateTraceparent = await httpRequest({
    port: stack.proxy.port,
    path: "/views/identity",
    rawHeaders: [
      ["omni-foundation-context", idHeaderEnvelope.envelope],
      ["traceparent", idHeaderEnvelope.traceparent],
      ["traceparent", idHeaderEnvelope.traceparent],
      ["accept", "application/json"],
    ],
  });
  assert.equal(duplicateTraceparent.status, 401);

  const signatureTamperEnvelope = await makeEnvelope("identity");
  const parts = signatureTamperEnvelope.envelope.split(".");
  const signatureBytes = Buffer.from(parts[2], "base64url");
  signatureBytes[0] ^= 0x01;
  parts[2] = signatureBytes.toString("base64url");
  const signatureTamper = await apiRequest({
    envelope: parts.join("."),
    traceparent: signatureTamperEnvelope.traceparent,
  });
  assert.equal(signatureTamper.status, 401);

  const claimMutations = [
    ["wrong issuer", (payload) => { payload.iss = "https://other-workload.example.test"; }],
    ["wrong workload", (payload) => { payload.sub = "portal-view-api"; }],
    ["wrong audience", (payload) => { payload.aud = "https://other-audience.example.test"; }],
    ["expired", (payload) => { payload.exp = Math.floor(Date.now() / 1000) - 5; }],
    ["not yet valid", (payload) => { payload.nbf = Math.floor(Date.now() / 1000) + 120; }],
    ["missing assertion reference", (payload) => { payload.actor.execution.assertion_reference = null; }],
    ["null assertion digest", (payload) => { payload.assertion_digest = null; }],
    ["wrong end_user shape", (payload) => { payload.actor.principal.end_user = null; }],
    ["scope action mismatch", (payload) => { payload.authorization_scope.action = "urn:omni:action:foundation.portal:view.write"; }],
    ["scope lowers freshness", (payload) => { payload.authorization_scope.effective_freshness_class = "PUBLIC_NONSECURITY"; }],
    ["scope operation mismatch", (payload) => { payload.authorization_scope.operation_digest = "sha256:" + "f".repeat(64); }],
  ];
  for (const [label, mutate] of claimMutations) {
    const base = await makeEnvelope("identity");
    const mutated = structuredClone(base.payload);
    mutate(mutated);
    let response = null;
    try {
      response = await apiRequest({
        envelope: resign(mutated),
        traceparent: base.traceparent,
      });
    } catch (error) {
      // Schema-invalid actor/scope shapes are rejected before signing by the
      // frozen ContextEnvelope schema; count that as a closed rejection.
      if (error instanceof ContractError) continue;
      throw error;
    }
    assert.ok([401, 403].includes(response.status), `${label} expected rejection, got ${response.status}`);
  }

  const bindingEnvelope = await makeEnvelope("identity");
  const queryTamper = await apiRequest({
    envelope: bindingEnvelope.envelope,
    traceparent: bindingEnvelope.traceparent,
    pathSuffix: "?extra=1",
  });
  assert.ok([401, 403].includes(queryTamper.status));
  const methodTamper = await apiRequest({
    envelope: bindingEnvelope.envelope,
    traceparent: bindingEnvelope.traceparent,
    method: "POST",
  });
  assert.equal(methodTamper.status, 405);
  const headerTamperEnvelope = await makeEnvelope("identity");
  const acceptTamper = await httpRequest({
    port: stack.proxy.port,
    path: "/views/identity",
    rawHeaders: [
      ["omni-foundation-context", headerTamperEnvelope.envelope],
      ["traceparent", headerTamperEnvelope.traceparent],
      ["accept", "text/plain"],
    ],
  });
  assert.ok([401, 403].includes(acceptTamper.status));
  for (const [label, extraHeaders] of [
    ["authorization", [["authorization", "Bearer secret-token"]]],
    ["cookie", [["cookie", "__Host-portal_session=SECRET"]]],
  ]) {
    const fresh = await makeEnvelope("identity");
    const response = await apiRequest({
      envelope: fresh.envelope,
      traceparent: fresh.traceparent,
      extraHeaders,
    });
    assert.equal(response.status, 401, label);
    assert.equal(response.json().error_code, "context_invalid", label);
  }

  // Body tampering on GET is detected because the actual bytes enter the binding.
  const bodyEnvelope = await makeEnvelope("identity");
  const bodyTamper = await httpRequest({
    port: stack.proxy.port,
    method: "GET",
    path: "/views/identity",
    rawHeaders: [
      ["omni-foundation-context", bodyEnvelope.envelope],
      ["traceparent", bodyEnvelope.traceparent],
      ["accept", "application/json"],
      ["content-type", "application/json"],
    ],
    body: "{}",
  });
  assert.ok([401, 403].includes(bodyTamper.status));
});

function buildAlternateTrustBundle({ actorTrust = "normal", actorKeyWindow = "valid", includeActorKey = true, contentKey, rootKey }) {
  const now = Date.now();
  const notBefore = new Date(now - 3600_000).toISOString();
  const validUntil = new Date(now + 3600_000).toISOString();
  const raws = JSON.parse(readFileSync(fixture.data.actor_key_file, "utf8"));
  const rawW = JSON.parse(readFileSync(fixture.data.workload_key_file, "utf8"));
  const actorJwk = { kty: "OKP", crv: "Ed25519", x: raws.x };
  const workloadJwk = { kty: "OKP", crv: "Ed25519", x: rawW.x };
  const rootJwk = rootKey.publicKey.export({ format: "jwk" });
  const rootPublic = { kty: "OKP", crv: "Ed25519", x: rootJwk.x };
  const usages = ["CONTENT", "ACTOR", "WORKLOAD"];
  const root = {
    root_id: "root-alt",
    root_revision: "1",
    root_digest: trustRootDigest({
      trust_domain: fixture.data.trust_domain,
      root_id: "root-alt",
      usages,
      public_key_jwk: rootPublic,
    }),
    usages,
    public_key_jwk: rootPublic,
    not_before: notBefore,
    valid_until: validUntil,
    state: "ACTIVE",
  };
  const contentPublic = contentKey.publicKey.export({ format: "jwk" });
  const keys = [
    {
      kid: "content-alt",
      root_id: "root-alt",
      issuer: "https://trust.foundation.test",
      usages: ["CONTENT"],
      public_key_jwk: { kty: "OKP", crv: "Ed25519", x: contentPublic.x },
      not_before: notBefore,
      valid_until: validUntil,
      state: "ACTIVE",
      key_revision: "1",
    },
    {
      kid: "workload-primary",
      root_id: "root-alt",
      issuer: fixture.data.workload_issuer,
      usages: ["WORKLOAD"],
      public_key_jwk: workloadJwk,
      not_before: notBefore,
      valid_until: validUntil,
      state: "ACTIVE",
      key_revision: "1",
    },
  ];
  if (includeActorKey) {
    keys.push({
      kid: fixture.data.actor_kid,
      root_id: "root-alt",
      issuer: fixture.data.actor_issuer,
      usages: ["ACTOR"],
      public_key_jwk: actorJwk,
      not_before: actorKeyWindow === "past" ? new Date(now - 7200_000).toISOString() : notBefore,
      valid_until: actorKeyWindow === "past" ? new Date(now - 3600_000).toISOString() : validUntil,
      state: "ACTIVE",
      key_revision: "1",
    });
  }
  const issuerTrusts = [
    {
      issuer: fixture.data.workload_issuer,
      allowed_usages: ["WORKLOAD_ENVELOPE"],
      allowed_actor_kinds: ["END_USER"],
      audiences: [fixture.data.api_audience],
      state: "ACTIVE",
      not_before: notBefore,
      valid_until: validUntil,
    },
  ];
  if (actorTrust !== "absent") {
    issuerTrusts.push({
      issuer: fixture.data.actor_issuer,
      allowed_usages: actorTrust === "wrong_usage" ? ["WORKLOAD_ENVELOPE"] : ["ACTOR_ASSERTION"],
      allowed_actor_kinds: actorTrust === "wrong_actor_kind" ? ["CALLER_ONLY"] : ["END_USER"],
      audiences: [fixture.data.api_audience],
      state: "ACTIVE",
      not_before: notBefore,
      valid_until: validUntil,
    });
  }
  const body = {
    schema: "omni.foundation.trust-bundle.v1",
    contract_version: "1.0",
    trust_domain: fixture.data.trust_domain,
    trust_scope: "GLOBAL",
    tenant_id: null,
    trust_revision: "1",
    issued_at: new Date(now - 60_000).toISOString(),
    not_before: notBefore,
    valid_until: validUntil,
    max_stale_ms: 300000,
    roots: [root],
    root_rotation_proofs: [],
    keys,
    issuer_trusts: issuerTrusts,
  };
  const contentDigest = "sha256:" + createHash("sha256")
    .update(Buffer.concat([
      Buffer.from("omni.foundation.trust-bundle.v1", "utf8"),
      Buffer.from([0]),
      Buffer.from(canonicalize(body)),
    ]))
    .digest("hex");
  const headerSegment = Buffer.from(canonicalize({
    alg: "EdDSA",
    contract_version: "1.0",
    digest_domain: "omni.foundation.trust-bundle.v1",
    kid: "content-alt",
    typ: "omni-trust-bundle+jws",
  })).toString("base64url");
  const payloadSegment = Buffer.from(canonicalize(body)).toString("base64url");
  const signature = cryptoSign(
    null,
    Buffer.from(`${headerSegment}.${payloadSegment}`, "ascii"),
    contentKey.privateKey,
  );
  const bundle = {
    ...body,
    content_digest: contentDigest,
    content_signatures: [`${headerSegment}.${payloadSegment}.${signature.toString("base64url")}`],
  };
  validateTrustBundle(bundle, { effectiveNow: new Date() });
  return bundle;
}

test("View API rejects envelopes through a TrustBundle without actor trust, usage, window or actor kind", async () => {
  const contentKey = generateKeyPairSync("ed25519");
  const rootKey = generateKeyPairSync("ed25519");
  const app = stack.bff.running.app;
  const genuine = await makeEnvelope("identity");
  const materialResolution = await resolvePortalMaterial(app.bffRuntime, new Date());
  const variants = [
    ["missing actor issuer trust", { actorTrust: "absent" }],
    ["wrong issuer trust usage", { actorTrust: "wrong_usage" }],
    ["wrong allowed actor kind", { actorTrust: "wrong_actor_kind" }],
    ["actor key outside window", { actorKeyWindow: "past" }],
    ["missing actor key", { includeActorKey: false }],
  ];
  for (const [label, options] of variants) {
    let rejected = false;
    try {
      const bundle = buildAlternateTrustBundle({ ...options, contentKey, rootKey });
      const material = new VerifiedContextMaterial({
        trustBundle: bundle,
        effectiveAction: materialResolution.loaded.effectiveAction,
        resourceDescriptor: materialResolution.loaded.resourceDescriptor,
        declaredFields: materialResolution.loaded.declaredFields,
        policyRevision: materialResolution.loaded.policyRevision,
        trustRevision: "1",
        expectedResourceInstanceDigest: null,
      });
      const factory = new ContextFactory({
        config: app.runtime.config,
        signingKey: app.runtime.signingKey,
        materialSource: { currentMaterial: () => material },
      });
      factory.verify(genuine.envelope, new ContextVerifyExpectation({
        material,
        expectedIssuer: fixture.data.workload_issuer,
        expectedWorkloadId: fixture.data.workload_id,
        expectedAudience: fixture.data.api_audience,
        effectiveNow: new Date(),
      }));
    } catch (error) {
      rejected = true;
      assert.ok(
        error instanceof ContractError
          && ["unauthenticated", "integrity_error", "forbidden", "invalid_request", "snapshot_stale"].includes(error.error_code),
        `${label}: ${String(error?.error_code)} ${String(error?.message)}`,
      );
    }
    assert.equal(rejected, true, label);
  }
});

test("logged-out sessions and changed identity epochs invalidate already signed contexts", async () => {
  const freshLogin = await loginPortal(fixture, stack.bffOrigin);
  assert.equal(freshLogin.callbackStatus, 302);
  const session = await currentSession(freshLogin.sessionCookie);
  const envelopeBeforeLogout = await makeEnvelope("identity", { session });
  const logout = await httpRequest({
    port: stack.bff.port,
    method: "POST",
    path: "/bff/logout",
    rawHeaders: [
      ["cookie", freshLogin.sessionCookie],
      ["x-portal-csrf", freshLogin.csrfToken],
      ["origin", stack.bffOrigin],
      ["content-type", "application/json"],
    ],
    body: "{}",
  });
  assert.equal(logout.status, 204);
  const rejectedLogout = await apiRequest({
    envelope: envelopeBeforeLogout.envelope,
    traceparent: envelopeBeforeLogout.traceparent,
  });
  assert.equal(rejectedLogout.status, 401);
  assert.equal(rejectedLogout.json().error_code, "revocation");

  const secondLogin = await loginPortal(fixture, stack.bffOrigin);
  assert.equal(secondLogin.callbackStatus, 302);
  const secondSession = await currentSession(secondLogin.sessionCookie);
  const envelopeBeforeEpoch = await makeEnvelope("identity", { session: secondSession });
  const epochBefore = Number(secondSession.identityEpoch);
  const mutated = await fixture.identityOp("disable-org-unit");
  assert.equal(Number(mutated.identity_epoch), epochBefore + 1);
  const rejectedEpoch = await apiRequest({
    envelope: envelopeBeforeEpoch.envelope,
    traceparent: envelopeBeforeEpoch.traceparent,
  });
  assert.equal(rejectedEpoch.status, 401);
  assert.equal(rejectedEpoch.json().error_code, "revocation");
});
