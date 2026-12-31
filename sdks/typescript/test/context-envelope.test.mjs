import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { inspect } from "node:util";

import {
  ContractError,
  HttpBody,
  InMemoryNonceStore,
  InMemoryReplayStore,
  ReplayGuard,
  asyncContextRecordDigest,
  attenuateAuthorizationScope,
  authorizationScopeDigest,
  buildRequestBinding,
  canonicalize,
  executionContextDigest,
  fieldProjectionDigest,
  httpBodyDigest,
  normalizeRequestUri,
  normalizeSemanticHeaders,
  parseJson,
  prepareContextEnvelopeSigning,
  requestBindingDigest,
  restoreAsyncContextRecord,
  signAsyncContextRecord,
  signContextEnvelope,
  validateActionInvocation,
  validateAuthorizationScope,
  validateResourceFacts,
  verifyAsyncContextRecord,
  verifyContextEnvelope,
  verifyRequestBinding,
} from "../dist/index.js";
import { assertContractError, vectorById } from "./helpers.mjs";

const PRIVATE_JWK = {
  kty: "OKP",
  crv: "Ed25519",
  x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
  d: "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A",
};

class ContextTrust {
  constructor(value) {
    assert.equal(value.test_only, true);
    assert.match(value.warning, /not a production TrustBundle/);
    this.value = value;
  }

  getContextEnvelopeKey(kid, context) {
    assert.equal(context.issuer, this.value.issuer);
    assert.equal(context.workloadId, this.value.workload_id);
    const key = this.value.keys[kid];
    assert.ok(key);
    return structuredClone(key);
  }
}

class AsyncContextTrust {
  constructor(value) {
    assert.equal(value.test_only, true);
    assert.match(value.warning, /not a production TrustBundle/);
    this.value = value;
  }

  getAsyncContextRecordKey(kid, context) {
    assert.equal(context.workloadId, this.value.workload_id);
    const key = this.value.keys[kid];
    assert.ok(key);
    return structuredClone(key);
  }
}

function contextInput(id = "context.envelope.accept") {
  const vector = vectorById.get(id);
  assert.ok(vector);
  return vector.input;
}

function scopeOptions(input) {
  return {
    effectiveAction: input.effective_action,
    resourceDescriptor: input.resource_descriptor,
    declaredFields: input.declared_fields,
    expectedResourceInstanceDigest: input.expected_resource_instance_digest,
  };
}

function verifyContext(input = contextInput(), parentContext) {
  return verifyContextEnvelope(input.jws, {
    trustView: new ContextTrust(input.test_only_trust),
    ...scopeOptions(input),
    expectedIssuer: input.expected_issuer,
    expectedWorkloadId: input.expected_workload_id,
    expectedAudience: input.expected_audience,
    effectiveNow: new Date(input.effective_now),
    ...(parentContext === undefined ? {} : { parentContext }),
  });
}

function endUserContextPayload(jws) {
  const payload = JSON.parse(Buffer.from(jws.split(".")[1], "base64url").toString("utf8"));
  const actorVector = vectorById.get("identity.actor-context.accept.full");
  assert.ok(actorVector);
  payload.actor = structuredClone(actorVector.input.value);
  const execution = payload.actor.execution;
  payload.assertion_digest = execution.assertion_reference.assertion_digest;
  payload.identity_revision = execution.identity_revision;
  return { payload, execution };
}

function refreshActorDigest(actor) {
  actor.execution_context_digest = executionContextDigest(actor.execution);
}

function resignContextPayload(input, payload) {
  const jws = signContextEnvelope(payload, {
    privateKeyJwk: PRIVATE_JWK,
    kid: "context-envelope-test1",
  });
  assert.equal(jws.split(".").length, 3);
  return jws;
}

test("raw bytes, URI and semantic headers produce the exact binding", () => {
  const bodyVector = vectorById.get("context.request-binding.body.accept");
  const bodyDigestVector = vectorById.get("context.http-body.raw-bytes.accept");
  const raw = Buffer.from(bodyVector.input.raw_base64, "base64");
  const original = Buffer.from(raw);
  const body = HttpBody.create(raw, bodyVector.input.content_type);
  assert.equal(body.digest, bodyDigestVector.expected.digest);
  assert.equal(body.byteLength, original.length);
  assert.equal(Object.hasOwn(body, "raw"), false);
  assert.equal("raw" in body, false);
  raw[0] = 0;
  assert.equal(body.digest, httpBodyDigest(original), "HttpBody must own its input bytes");
  assert.doesNotMatch(body.toString(), /\{"n":1\}/);
  assert.doesNotMatch(inspect(body), /\{"n":1\}/);
  assertContractError(() => HttpBody.create(Buffer.from('{"n":1}'), null));
  assert.equal(
    normalizeRequestUri("HTTPS://API.Example.TEST:443/v1/a/../doc?z=%2F&a=2"),
    "https://api.example.test/v1/doc?z=%2F&a=2",
  );
  assertContractError(() => normalizeRequestUri("https://api.example.test/v1?x=1&x=2"));
  assert.equal(normalizeRequestUri("https://[2001:db8::1]:443/a"), "https://[2001:db8::1]/a");

  const binding = buildRequestBinding({
    method: bodyVector.input.method,
    uri: bodyVector.input.uri,
    body,
    semanticHeaders: bodyVector.input.semantic_headers,
    operationDigest: bodyVector.input.operation_digest,
  });
  assert.equal(Buffer.from(canonicalize(binding)).toString("hex"), bodyVector.expected.canonical_hex);
  assert.equal(requestBindingDigest(binding), bodyVector.expected.digest);
  assert.equal(httpBodyDigest(original), body.digest);
  assert.equal(HttpBody.create(original, body.contentType).digest, body.digest);
});

test("HTTP body enforces the 16 MiB contract limit", () => {
  const limit = 16 * 1024 * 1024;
  const accepted = HttpBody.create(new Uint8Array(limit), "application/octet-stream");
  assert.equal(accepted.byteLength, limit);
  assertContractError(
    () => HttpBody.create(new Uint8Array(limit + 1), "application/octet-stream"),
  );
});

test("HTTP body enforces normalized content-type length and keeps bytes private", () => {
  const prefix = "text/plain;x=";
  const boundary = prefix + "x".repeat(256 - prefix.length);
  assert.equal(HttpBody.create(new Uint8Array(0), boundary).contentType, boundary);
  assertContractError(() => HttpBody.create(new Uint8Array(0), boundary + "x"));
  const body = HttpBody.create(Buffer.from("private-body"), "text/plain");
  assert.equal(Object.hasOwn(body, "raw"), false);
  assert.equal("raw" in body, false);
  assert.equal(body.byteLength, Buffer.byteLength("private-body"));
  assert.match(body.digest, /^sha256:[0-9a-f]{64}$/);
});

test("request verification rejects body/header/path/query substitution", () => {
  const vector = vectorById.get("context.request-binding.body.accept");
  const raw = Buffer.from(vector.input.raw_base64, "base64");
  const body = HttpBody.create(raw, vector.input.content_type);
  const input = {
    method: vector.input.method,
    uri: vector.input.uri,
    body,
    semanticHeaders: vector.input.semantic_headers,
    operationDigest: vector.input.operation_digest,
  };
  const binding = buildRequestBinding(input);
  verifyRequestBinding(binding, input);
  for (const changed of [
    { ...input, body: HttpBody.create(Buffer.from('{"n":1} '), "application/json") },
    { ...input, semanticHeaders: { ...input.semanticHeaders, accept: ["text/plain"] } },
    { ...input, uri: input.uri.replace("mode=exact", "mode=changed") },
  ]) {
    assertContractError(() => verifyRequestBinding(binding, changed), "integrity_error");
  }
  assertContractError(() => buildRequestBinding({
    ...input,
    semanticHeaders: { ...input.semanticHeaders, "content-type": ["text/plain"] },
  }), "context_mismatch");
});

test("scope digest is mechanical and invocation cannot widen it", () => {
  const vector = vectorById.get("context.authorization-scope.accept");
  const options = scopeOptions(vector.input);
  const material = validateAuthorizationScope(vector.input.value, options);
  assert.equal(material.digest, vector.expected.digest);
  assert.equal(authorizationScopeDigest(vector.input.value, options), material.digest);
  const selfDigest = structuredClone(vector.input.value);
  selfDigest.scope_digest = material.digest;
  assertContractError(() => validateAuthorizationScope(selfDigest, options));

  const collection = structuredClone(vector.input.value);
  collection.resource.selector = { kind: "COLLECTION", resource_instance_digest: null };
  assertContractError(() => validateAuthorizationScope(collection, options), "context_mismatch");

  const sealed = verifyContext();
  const invocationVector = vectorById.get("context.action-invocation.accept");
  const invocation = validateActionInvocation(invocationVector.input.value, {
    verifiedScope: sealed.authorizationScope,
  });
  const selfReported = structuredClone(invocationVector.input.value);
  selfReported.action = "urn:omni:action:documents:write";
  assertContractError(() => validateActionInvocation(selfReported, {
    verifiedScope: sealed.authorizationScope,
  }), "context_mismatch");
  assertContractError(() => validateActionInvocation(invocationVector.input.value, {
    verifiedScope: { digest: sealed.scope.digest },
  }));
  assert.equal(invocation.scopeDigest, sealed.scope.digest);
});

test("STRING_SET sorts by canonical JSON UTF-8 bytes including non-BMP values", () => {
  const vector = vectorById.get("context.resource-facts.accept");
  assert.ok(vector);
  const value = structuredClone(vector.input.value);
  value.attributes.tags = ["\u{10000}", "\uE000"];
  const material = validateResourceFacts(value, {
    resourceDescriptor: vector.input.resource_descriptor,
  });
  assert.deepEqual(material.value.attributes.tags, ["\uE000", "\u{10000}"]);
  assert.equal(
    material.digest,
    "sha256:e720971ba1d13c508967c9d4f71d4b69fafba020a98957b6bc81cfd0b634e0f5",
  );
  assert.deepEqual(
    JSON.parse(Buffer.from(material.canonical).toString("utf8")).attributes.tags,
    ["\uE000", "\u{10000}"],
  );
});

test("semantic headers reject raw credentials under non-sensitive names", () => {
  for (const rawCredential of [
    "Bearer raw-token",
    "cookie=session-value",
    "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhbGljZSJ9.",
    "-----BEGIN PRIVATE KEY-----",
  ]) {
    assertContractError(() => normalizeSemanticHeaders({
      "x-diagnostic": [` ${rawCredential} `],
    }));
  }
});

test("credential aliases and structural-name escapes are rejected before signing", () => {
  const vector = vectorById.get("context.async-context.accept");
  assert.ok(vector);
  for (const key of [
    "privateKey",
    "token",
    "raw_token",
    "opaque_token",
    "rawToken",
    "opaqueToken",
    "sessionTokenSuffix",
    "token_id_digest",
    "authorizationScope",
  ]) {
    const record = structuredClone(vector.input.value);
    record.extensions["acme.credentials"] = { [key]: "raw-test-secret" };
    assertContractError(() => signAsyncContextRecord(record, {
      privateKeyJwk: PRIVATE_JWK,
      kid: "async-record-test1",
    }));
  }
  for (const name of [
    "x-auth-token",
    "x-access-token",
    "x-api-token",
    "authorization-scope",
    "token-id-digest",
  ]) {
    assertContractError(() => normalizeSemanticHeaders({ [name]: ["raw-test-secret"] }));
  }
  assert.deepEqual(
    normalizeSemanticHeaders({ "trace-id": ["test-trace"] }),
    { "trace-id": ["test-trace"] },
  );
  assert.doesNotThrow(() => signAsyncContextRecord(vector.input.value, {
    privateKeyJwk: PRIVATE_JWK,
    kid: "async-record-test1",
  }));
});

test("signed envelope maps NumericDate calendar overflow to invalid_request", () => {
  const input = contextInput();
  const payload = JSON.parse(Buffer.from(input.jws.split(".")[1], "base64url").toString("utf8"));
  payload.iat = 253402300740;
  payload.nbf = 253402300740;
  payload.exp = 253402300800;
  const jws = resignContextPayload(input, payload);
  assertContractError(() => verifyContext({ ...input, jws }), "invalid_request");
});

test("request URI rejects whitespace and invalid authorities while preserving valid forms", () => {
  for (const invalid of [
    " https://api.example.test/v1",
    "https://api.example.test/v1\t/doc",
    "https://api.example.test/v1\n/doc",
    "https://api.example.test/v1\u00a0/doc",
    "https://api.example.test:0/v1",
    "https://api.example.test:/v1",
    "https://api.example.test:65536/v1",
    "https://:443/v1",
    "https://user@api.example.test/v1",
    "https://api..example.test/v1",
    "https://[2001:db8::1/v1",
  ]) {
    assertContractError(() => normalizeRequestUri(invalid));
  }
  assert.equal(
    normalizeRequestUri("https://api.example.test:8443/v1//doc?z=%2F"),
    "https://api.example.test:8443/v1//doc?z=%2F",
  );
  assert.equal(normalizeRequestUri("ws://api.example.test:80"), "ws://api.example.test/");
});

test("context envelope is signed, verified and replay protected by exact owner", () => {
  const input = contextInput();
  const verified = verifyContext(input);
  assert.equal(verified.payload.jti, "context-request-one");
  assert.equal(verified.rawEnvelopeDigest, vectorById.get("context.envelope.accept").expected.raw_envelope_digest);
  const payload = JSON.parse(Buffer.from(input.jws.split(".")[1], "base64url").toString("utf8"));
  assert.equal(signContextEnvelope(payload, {
    privateKeyJwk: PRIVATE_JWK,
    kid: "context-envelope-test1",
  }), input.jws);

  const store = new InMemoryReplayStore();
  const guard = new ReplayGuard(store);
  assert.equal(guard.consume(verified, { effectiveNow: new Date(input.effective_now) })?.jti, "context-request-one");
  verified.scope.value.effective_freshness_class = "PUBLIC_NONSECURITY";
  verified.effectiveAction.effective_category = "PUBLIC_NONSECURITY";
  verified.actor.value.principal.actor_kind = "CALLER_ONLY";
  assertContractError(
    () => guard.consume(verified, { effectiveNow: new Date(input.effective_now) }),
    "integrity_error",
  );
  assertContractError(
    () => guard.consume({ ...verified, audience: "https://other.example.test" }, {
      effectiveNow: new Date(input.effective_now),
    }),
  );

  const publicInput = contextInput("context.replay.public-exemption.accept");
  const publicVerified = verifyContext(publicInput);
  assert.equal(new ReplayGuard(new InMemoryReplayStore()).consume(publicVerified, {
    effectiveNow: new Date(publicInput.effective_now),
  }), null);
});

test("context continuation increments hop and binds the raw parent bytes", () => {
  const input = contextInput();
  const parent = verifyContext(input);
  const childPayload = JSON.parse(Buffer.from(input.jws.split(".")[1], "base64url").toString("utf8"));
  childPayload.hop = 1;
  childPayload.parent_envelope_digest = parent.rawEnvelopeDigest;
  childPayload.jti = "context-request-two";
  childPayload.authorization_scope.parent_scope_digest = parent.scope.digest;
  childPayload.authorization_scope.field_projection = { fields: ["title"] };
  childPayload.authorization_scope.field_projection_digest = fieldProjectionDigest({ fields: ["title"] });
  const childJws = signContextEnvelope(childPayload, {
    privateKeyJwk: PRIVATE_JWK,
    kid: "context-envelope-test1",
  });
  parent.payload.hop = 99;
  parent.actor.value.execution.assertion_reference = {
    actor_issuer: "https://mutated.invalid",
    actor_issuer_key_thumbprint: "A".repeat(43),
    assertion_digest: `sha256:${"9".repeat(64)}`,
  };
  parent.scope.value.parent_scope_digest = `sha256:${"9".repeat(64)}`;
  const child = verifyContextEnvelope(childJws, {
    trustView: new ContextTrust(input.test_only_trust),
    ...scopeOptions(input),
    expectedIssuer: input.expected_issuer,
    expectedWorkloadId: input.expected_workload_id,
    expectedAudience: input.expected_audience,
    effectiveNow: new Date(input.effective_now),
    parentContext: parent,
  });
  assert.equal(child.payload.hop, 1);
  assertContractError(() => attenuateAuthorizationScope(
    { ...parent.scope.value, field_projection: { fields: ["title"] }, field_projection_digest: fieldProjectionDigest({ fields: ["title"] }) },
    parent.scope.value,
    scopeOptions(input),
  ), "integrity_error");
});

test("first-hop scope requires a null parent digest and continuation binds the parent digest", () => {
  const input = contextInput();
  const firstHopPayload = JSON.parse(Buffer.from(input.jws.split(".")[1], "base64url").toString("utf8"));
  firstHopPayload.authorization_scope.parent_scope_digest = `sha256:${"7".repeat(64)}`;
  const firstHopJws = resignContextPayload(input, firstHopPayload);
  assertContractError(() => verifyContext({ ...input, jws: firstHopJws }), "invalid_request");

  const parent = verifyContext(input);
  const childPayload = JSON.parse(Buffer.from(input.jws.split(".")[1], "base64url").toString("utf8"));
  childPayload.hop = 1;
  childPayload.parent_envelope_digest = parent.rawEnvelopeDigest;
  childPayload.jti = "context-request-wrong-scope-parent";
  childPayload.authorization_scope.parent_scope_digest = `sha256:${"9".repeat(64)}`;
  const childJws = resignContextPayload(input, childPayload);
  assertContractError(
    () => verifyContext({ ...input, jws: childJws }, parent),
    "integrity_error",
  );
});

test("continuation rejects assertion_reference replacement including null to non-null", () => {
  const input = contextInput();
  const active = endUserContextPayload(input.jws);
  const parentJws = resignContextPayload(input, active.payload);
  const parent = verifyContext({ ...input, jws: parentJws });
  const childPayload = structuredClone(active.payload);
  childPayload.hop = 1;
  childPayload.parent_envelope_digest = parent.rawEnvelopeDigest;
  childPayload.jti = "context-request-assertion-replaced";
  childPayload.authorization_scope.parent_scope_digest = parent.scope.digest;
  childPayload.actor.execution.assertion_reference.actor_issuer = "https://mutated.assertion.invalid";
  refreshActorDigest(childPayload.actor);
  const replacedJws = resignContextPayload(input, childPayload);
  assertContractError(
    () => verifyContext({ ...input, jws: replacedJws }, parent),
    "forbidden",
  );

  const nullParentPayload = structuredClone(active.payload);
  const assertionReference = structuredClone(nullParentPayload.actor.execution.assertion_reference);
  nullParentPayload.actor.execution.assertion_reference = null;
  nullParentPayload.assertion_digest = null;
  refreshActorDigest(nullParentPayload.actor);
  const nullParentJws = resignContextPayload(input, nullParentPayload);
  const nullParent = verifyContext({ ...input, jws: nullParentJws });
  const nullChildPayload = structuredClone(nullParentPayload);
  nullChildPayload.hop = 1;
  nullChildPayload.parent_envelope_digest = nullParent.rawEnvelopeDigest;
  nullChildPayload.jti = "context-request-assertion-added";
  nullChildPayload.authorization_scope.parent_scope_digest = nullParent.scope.digest;
  nullChildPayload.actor.execution.assertion_reference = assertionReference;
  nullChildPayload.assertion_digest = assertionReference.assertion_digest;
  refreshActorDigest(nullChildPayload.actor);
  const addedJws = resignContextPayload(input, nullChildPayload);
  assertContractError(
    () => verifyContext({ ...input, jws: addedJws }, nullParent),
    "forbidden",
  );
});

test("continuation rejects adding delegation to a parent with no delegation", () => {
  const input = contextInput();
  const active = endUserContextPayload(input.jws);
  const parentJws = resignContextPayload(input, active.payload);
  const parent = verifyContext({ ...input, jws: parentJws });
  const childPayload = structuredClone(active.payload);
  childPayload.hop = 1;
  childPayload.parent_envelope_digest = parent.rawEnvelopeDigest;
  childPayload.jti = "context-request-delegation-added";
  childPayload.authorization_scope.parent_scope_digest = parent.scope.digest;
  childPayload.actor.execution.delegation = {
    root_delegation_id: "delegation-root",
    leaf_delegation_id: "delegation-leaf",
    leaf_grant_digest: `sha256:${"3".repeat(64)}`,
    remaining_depth: 1,
    chain_digest: `sha256:${"5".repeat(64)}`,
    chain_refs: [
      { delegation_id: "delegation-root", delegation_revision: "4", state: "ACTIVE" },
      { delegation_id: "delegation-leaf", delegation_revision: "5", state: "ACTIVE" },
    ],
  };
  refreshActorDigest(childPayload.actor);
  const childJws = resignContextPayload(input, childPayload);
  assertContractError(
    () => verifyContext({ ...input, jws: childJws }, parent),
    "forbidden",
  );
});

test("signed context envelope rejects a revoked end-user session", () => {
  const input = contextInput();
  const { payload, execution } = endUserContextPayload(input.jws);
  execution.session.state = "REVOKED";
  refreshActorDigest(payload.actor);
  const jws = resignContextPayload(input, payload);
  assertContractError(() => verifyContext({ ...input, jws }), "forbidden");
});

test("signed context envelope rejects a delegation chain with a non-active hop", () => {
  const input = contextInput();
  const { payload, execution } = endUserContextPayload(input.jws);
  execution.delegation = {
    root_delegation_id: "delegation-root",
    leaf_delegation_id: "delegation-leaf",
    leaf_grant_digest: `sha256:${"3".repeat(64)}`,
    remaining_depth: 1,
    chain_digest: `sha256:${"5".repeat(64)}`,
    chain_refs: [
      { delegation_id: "delegation-root", delegation_revision: "4", state: "ACTIVE" },
      { delegation_id: "delegation-leaf", delegation_revision: "5", state: "REVOKED" },
    ],
  };
  refreshActorDigest(payload.actor);
  const jws = resignContextPayload(input, payload);
  assertContractError(() => verifyContext({ ...input, jws }), "forbidden");
});

test("nonce and replay owners are independent and LOCAL_READ always consumes", () => {
  const nonce = "a".repeat(21) + "g";
  const validUntil = new Date("2024-01-01T00:00:40.000Z");
  const effectiveNow = new Date("2024-01-01T00:00:10.000Z");
  const nonceStore = new InMemoryNonceStore();
  nonceStore.consume({ purpose: "FENCE", nonce, validUntil, effectiveNow });
  nonceStore.consume({ purpose: "PERMIT_ISSUE", nonce, validUntil, effectiveNow });
  assertContractError(
    () => nonceStore.consume({ purpose: "FENCE", nonce, validUntil, effectiveNow }),
    "integrity_error",
  );
  new InMemoryReplayStore().consume({
    iss: "https://workload-issuer.example.test",
    aud: "https://foundation.example.test",
    jti: nonce,
    requestBindingDigest: `sha256:${"6".repeat(64)}`,
    expiresAt: new Date("2024-01-01T00:01:50.000Z"),
    effectiveNow,
  });
  assert.equal(nonceStore.records.length, 2);
});

function resignAsyncMutation(value) {
  const record = structuredClone(value);
  record.record_digest = asyncContextRecordDigest(record);
  return signAsyncContextRecord(record, {
    privateKeyJwk: PRIVATE_JWK,
    kid: "async-record-test1",
  });
}

test("async record restores the same actor and binding and can be re-signed", () => {
  const vector = vectorById.get("context.async-context.accept");
  const input = vector.input;
  const verifyOptions = {
    trustView: new AsyncContextTrust(input.test_only_trust),
    ...scopeOptions(input),
    expectedOriginalWorkloadId: input.expected_original_workload_id,
    effectiveNow: new Date(input.effective_now),
  };
  const verified = restoreAsyncContextRecord(input.value, {
    ...verifyOptions,
    currentActor: input.current_actor,
  });
  assert.equal(verifyAsyncContextRecord(input.value, verifyOptions).digest, verified.digest);
  assert.equal(verified.digest, vector.expected.record_digest);
  assert.equal(verified.verifiedKids[0], vector.expected.verified_kid);
  assert.equal(Object.hasOwn(verified.record, "scope_digest"), false);
  const resigned = signAsyncContextRecord(input.value, {
    privateKeyJwk: PRIVATE_JWK,
    kid: "async-record-test1",
  });
  assert.deepEqual(resigned.record_signatures, input.value.record_signatures);
  restoreAsyncContextRecord(resigned, {
    ...verifyOptions,
    currentActor: input.current_actor,
  });

  const derivedScope = structuredClone(input.value);
  derivedScope.scope_digest = verified.scopeDigest;
  assertContractError(() => verifyAsyncContextRecord(derivedScope, {
    trustView: new AsyncContextTrust(input.test_only_trust),
    ...scopeOptions(input),
    expectedOriginalWorkloadId: input.expected_original_workload_id,
    effectiveNow: new Date(input.effective_now),
  }));

  const credential = structuredClone(input.value);
  credential.extensions["acme.async"] = { bearer_token: "raw-secret" };
  assertContractError(() => signAsyncContextRecord(credential, {
    privateKeyJwk: PRIVATE_JWK,
    kid: "async-record-test1",
  }));
});

test("async restoration rejects null delegation and assertion presence expansion", () => {
  const vector = vectorById.get("context.async-context.accept");
  const input = vector.input;
  const verifyOptions = {
    trustView: new AsyncContextTrust(input.test_only_trust),
    ...scopeOptions(input),
    expectedOriginalWorkloadId: input.expected_original_workload_id,
    effectiveNow: new Date(input.effective_now),
  };
  const nullRecord = structuredClone(input.value);
  nullRecord.actor.execution.delegation = null;
  nullRecord.actor.execution.assertion_reference = null;
  nullRecord.actor.execution_context_digest = executionContextDigest(nullRecord.actor.execution);
  nullRecord.assertion_digest = null;
  const signed = resignAsyncMutation(nullRecord);
  const verified = verifyAsyncContextRecord(signed, verifyOptions);
  restoreAsyncContextRecord(signed, { ...verifyOptions, currentActor: nullRecord.actor });
  assert.equal(verified.digest, nullRecord.record_digest);
  assertContractError(() => verifyAsyncContextRecord(signed, {
    ...verifyOptions,
    currentActor: nullRecord.actor,
  }));

  const delegationVector = vectorById.get("context.async-context.reject-add-delegation");
  assert.ok(delegationVector);
  assertContractError(() => restoreAsyncContextRecord(delegationVector.input.value, {
    trustView: new AsyncContextTrust(delegationVector.input.test_only_trust),
    ...scopeOptions(delegationVector.input),
    expectedOriginalWorkloadId: delegationVector.input.expected_original_workload_id,
    effectiveNow: new Date(delegationVector.input.effective_now),
    currentActor: delegationVector.input.current_actor,
  }), "forbidden");

  const assertionVector = vectorById.get("context.async-context.reject-add-assertion");
  assert.ok(assertionVector);
  assertContractError(() => restoreAsyncContextRecord(assertionVector.input.value, {
    trustView: new AsyncContextTrust(assertionVector.input.test_only_trust),
    ...scopeOptions(assertionVector.input),
    expectedOriginalWorkloadId: assertionVector.input.expected_original_workload_id,
    effectiveNow: new Date(assertionVector.input.effective_now),
    currentActor: assertionVector.input.current_actor,
  }), "forbidden");
});

test("async restoration requires complete session and delegation equality", () => {
  const sessionVector = vectorById.get("context.async-context.reject-add-delegation");
  assert.ok(sessionVector);
  const sessionOptions = {
    trustView: new AsyncContextTrust(sessionVector.input.test_only_trust),
    ...scopeOptions(sessionVector.input),
    expectedOriginalWorkloadId: sessionVector.input.expected_original_workload_id,
    effectiveNow: new Date(sessionVector.input.effective_now),
  };
  const sessionActor = structuredClone(sessionVector.input.value.actor);
  sessionActor.execution.session.session_revision = "8";
  sessionActor.execution_context_digest = executionContextDigest(sessionActor.execution);
  assertContractError(() => restoreAsyncContextRecord(sessionVector.input.value, {
    ...sessionOptions,
    currentActor: sessionActor,
  }), "forbidden");

  const depthVector = vectorById.get("context.async-context.reject-add-delegation");
  assert.ok(depthVector);
  const record = structuredClone(depthVector.input.value);
  const delegation = structuredClone(depthVector.input.current_actor.execution.delegation);
  delegation.remaining_depth = 1;
  record.actor.execution.delegation = delegation;
  record.actor.execution_context_digest = executionContextDigest(record.actor.execution);
  const signed = resignAsyncMutation(record);
  const currentActor = structuredClone(record.actor);
  currentActor.execution.delegation.remaining_depth = 0;
  currentActor.execution_context_digest = executionContextDigest(currentActor.execution);
  assertContractError(() => restoreAsyncContextRecord(signed, {
    ...sessionOptions,
    currentActor,
  }), "forbidden");
});

test("async restore rejects actor replacement and expired authorization", () => {
  const tenantVector = vectorById.get("context.async-context.reject-tenant");
  assert.throws(
    () => restoreAsyncContextRecord(tenantVector.input.value, {
      trustView: new AsyncContextTrust(tenantVector.input.test_only_trust),
      ...scopeOptions(tenantVector.input),
      expectedOriginalWorkloadId: tenantVector.input.expected_original_workload_id,
      effectiveNow: new Date(tenantVector.input.effective_now),
      currentActor: tenantVector.input.current_actor,
    }),
    (error) => error instanceof ContractError && error.error_code === "forbidden",
  );
  const expired = vectorById.get("context.async-context.reject-expired");
  assert.throws(
    () => verifyAsyncContextRecord(expired.input.value, {
      trustView: new AsyncContextTrust(expired.input.test_only_trust),
      ...scopeOptions(expired.input),
      expectedOriginalWorkloadId: expired.input.expected_original_workload_id,
      effectiveNow: new Date(expired.input.effective_now),
    }),
    (error) => error instanceof ContractError && error.error_code === "forbidden",
  );
});

test("context envelope signing input matches signContextEnvelope byte for byte", () => {
  const input = contextInput();
  const payload = JSON.parse(Buffer.from(input.jws.split(".")[1], "base64url").toString("utf8"));
  const kid = "context-envelope-test1";
  const compact = signContextEnvelope(payload, { privateKeyJwk: PRIVATE_JWK, kid });
  const material = prepareContextEnvelopeSigning(payload, { kid });
  const [protectedSegment, payloadSegment, signatureSegment] = compact.split(".");
  assert.equal(Object.isFrozen(material), true);
  assert.equal(material.protectedSegment, protectedSegment);
  assert.equal(material.payloadSegment, payloadSegment);
  assert.equal(Buffer.from(material.signingInput).toString("ascii"), `${protectedSegment}.${payloadSegment}`);
  assert.equal(material.finalize(Buffer.from(signatureSegment, "base64url")), compact);
  assert.deepEqual(
    JSON.parse(Buffer.from(material.protectedSegment, "base64url").toString("utf8")),
    {
      alg: "EdDSA",
      contract_version: "1.0",
      digest_domain: "omni.foundation.context-envelope.v1",
      kid,
      typ: "omni-context-envelope+jws",
    },
  );
  const verified = verifyContextEnvelope(material.finalize(Buffer.from(signatureSegment, "base64url")), {
    trustView: new ContextTrust(input.test_only_trust),
    ...scopeOptions(input),
    expectedIssuer: input.expected_issuer,
    expectedWorkloadId: input.expected_workload_id,
    expectedAudience: input.expected_audience,
    effectiveNow: new Date(input.effective_now),
  });
  assert.equal(verified.verifiedKid, kid);
});

test("context envelope signing input rejects malformed payloads, kids and signatures", () => {
  const payload = JSON.parse(Buffer.from(contextInput().jws.split(".")[1], "base64url").toString("utf8"));
  const kid = "context-envelope-test1";

  const missing = structuredClone(payload);
  delete missing.jti;
  assertContractError(() => prepareContextEnvelopeSigning(missing, { kid }));

  const extra = structuredClone(payload);
  extra.scope_digest = "sha256:" + "a".repeat(64);
  assertContractError(() => prepareContextEnvelopeSigning(extra, { kid }));

  const credential = structuredClone(payload);
  credential.extensions = { "acme.access_token": "not-a-real-value" };
  assertContractError(() => prepareContextEnvelopeSigning(credential, { kid }));

  assertContractError(() => prepareContextEnvelopeSigning(payload, { kid: "1-invalid" }));
  assertContractError(() => prepareContextEnvelopeSigning(payload, { kid: "BadKid" }));
  assertContractError(() => prepareContextEnvelopeSigning(payload, null));

  const material = prepareContextEnvelopeSigning(payload, { kid });
  assertContractError(() => material.finalize(new Uint8Array(63)));
  assertContractError(() => material.finalize(new Uint8Array(65)));
  assertContractError(() => material.finalize("not-bytes"));
});

test("parseJson is the strict contract parser exported for Node consumers", () => {
  assert.deepEqual(parseJson(Buffer.from('{"b":1,"a":[true,null,"x"]}')), { b: 1, a: [true, null, "x"] });
  assertContractError(() => parseJson(Buffer.from('{"a":1,"a":2}')));
  assertContractError(() => parseJson(Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from('{"a":1}')])));
  assertContractError(() => parseJson(Buffer.from('{"n":9007199254740992}')));
  assertContractError(() => parseJson(Buffer.from('{"n":1e999}')));
  assertContractError(() => parseJson(Buffer.from('{"n":NaN}')));
  assertContractError(() => parseJson(new Uint8Array([0xff, 0xfe])));
  assert.deepEqual(parseJson(Buffer.from('{"n":1.5}'), { safeNumberRange: true }), { n: 1.5 });
  assertContractError(() => parseJson(Buffer.from('{"n":9007199254740992}'), { safeNumberRange: true }));
});

function canonicalDomainDigest(domain, value) {
  return "sha256:" + createHash("sha256")
    .update(Buffer.concat([Buffer.from(domain, "utf8"), Buffer.from([0]), Buffer.from(canonicalize(value))]))
    .digest("hex");
}

function canonicalExpressionOrder(expressions) {
  return [...expressions].sort((left, right) => Buffer.compare(
    Buffer.from(canonicalize(left)),
    Buffer.from(canonicalize(right)),
  ));
}

function dataScopeFixture(expression) {
  const body = {
    scope_id: "scope-a",
    resource_type: "urn:omni:resource:documents:document",
    expression,
    required_features: [],
    attribute_schema_digest: "sha256:" + "5".repeat(64),
    policy_revision: "7",
  };
  return { ...body, scope_digest: canonicalDomainDigest("omni.foundation.data-scope.v1", body) };
}

const TENANT_A = {
  op: "EQ",
  args: [
    { kind: "ATTR", source: "TENANT", name: "tenant_id" },
    { kind: "LITERAL", type: "STRING", value: "tenant-a" },
  ],
};
const TENANT_B = {
  op: "EQ",
  args: [
    { kind: "ATTR", source: "TENANT", name: "tenant_id" },
    { kind: "LITERAL", type: "STRING", value: "tenant-b" },
  ],
};
const CALLER_A = {
  op: "EQ",
  args: [
    { kind: "ATTR", source: "CALLER", name: "caller_id" },
    { kind: "LITERAL", type: "STRING", value: "caller-a" },
  ],
};

function attenuationScenario(parentDataScope, childDataScope) {
  const input = structuredClone(vectorById.get("context.scope-attenuation.accept").input);
  const options = scopeOptions(input);
  input.parent.data_scope = parentDataScope;
  input.parent.data_scope_digest = parentDataScope === null ? null : parentDataScope.scope_digest;
  input.child.parent_scope_digest = authorizationScopeDigest(input.parent, options);
  input.child.data_scope = childDataScope;
  input.child.data_scope_digest = childDataScope === null ? null : childDataScope.scope_digest;
  return { input, options };
}

test("DataScope attenuation accepts null-parent narrowing and equal scopes", () => {
  const narrowed = dataScopeFixture(TENANT_A);
  let scenario = attenuationScenario(null, narrowed);
  let material = attenuateAuthorizationScope(scenario.input.parent, scenario.input.child, scenario.options);
  assert.deepEqual(material.value.data_scope, narrowed);
  assert.equal(material.digest, authorizationScopeDigest(scenario.input.child, scenario.options));

  const equal = dataScopeFixture(TENANT_A);
  scenario = attenuationScenario(equal, equal);
  material = attenuateAuthorizationScope(scenario.input.parent, scenario.input.child, scenario.options);
  assert.deepEqual(material.value.data_scope, equal);
});

test("DataScope attenuation accepts a canonical AND root that keeps one parent member", () => {
  const parent = dataScopeFixture(TENANT_A);
  const childDataScope = dataScopeFixture({
    op: "AND",
    args: canonicalExpressionOrder([TENANT_A, CALLER_A]),
  });
  const scenario = attenuationScenario(parent, childDataScope);
  const material = attenuateAuthorizationScope(scenario.input.parent, scenario.input.child, scenario.options);
  assert.deepEqual(material.value.data_scope, childDataScope);
});

test("DataScope attenuation rejects OR wrapping, negation, widening and malformed AND roots", () => {
  const parent = dataScopeFixture(TENANT_A);

  const rejected = (childDataScope) => {
    const scenario = attenuationScenario(parent, childDataScope);
    assertContractError(() => attenuateAuthorizationScope(
      scenario.input.parent,
      scenario.input.child,
      scenario.options,
    ));
  };

  rejected(dataScopeFixture({ op: "OR", args: canonicalExpressionOrder([TENANT_A, CALLER_A]) }));
  rejected(dataScopeFixture({
    op: "AND",
    args: canonicalExpressionOrder([TENANT_A, { op: "NOT", args: [TENANT_A] }]),
  }));
  rejected(dataScopeFixture({
    op: "AND",
    args: canonicalExpressionOrder([CALLER_A, TENANT_B]),
  }));
  rejected(null);
  rejected(dataScopeFixture({ op: "AND", args: [TENANT_A, CALLER_A] }));
  rejected(dataScopeFixture({
    op: "AND",
    args: canonicalExpressionOrder([TENANT_A, TENANT_A, CALLER_A]),
  }));
  rejected(dataScopeFixture({
    op: "AND",
    args: canonicalExpressionOrder([TENANT_A, CALLER_A, CALLER_A]),
  }));
  rejected(dataScopeFixture({ op: "ALL", args: canonicalExpressionOrder([TENANT_A, CALLER_A]) }));
});
