import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";

import {
  HttpBody,
  buildRequestBinding,
  canonicalize,
  executionContextDigest,
  principalContextDigest,
  requestBindingDigest,
  resourceFactsDigest,
  signContextEnvelope,
  validateAuthorizationScope,
  verifyContextEnvelope,
  verifyRequestBinding,
} from "@foundation/sdk-core";
import { VerifiedContextMaterial, publicKeyThumbprint } from "@foundation/sdk-node";

import {
  PORTAL_VIEW_ACTION,
  PORTAL_VIEW_RESOURCE_TYPE,
  buildPortalAuthorizationScope,
  buildPortalRequestBinding,
  portalOperationDigest,
  portalPayloadDigest,
  portalResourceId,
} from "../../dist/context-call.js";
import {
  HttpError,
  OPERATION_DIGEST_DOMAIN,
  PAYLOAD_DIGEST_DOMAIN,
  domainDigestJson,
  generateTraceparent,
} from "../../dist/security.js";
import { makeTestMaterial } from "../support/harness.mjs";


const NOW = new Date("2026-12-31T12:00:00.250Z");
const EFFECTIVE_NOW = new Date("2026-12-31T12:00:00.000Z");

function materialFixture() {
  const material = makeTestMaterial();
  const verified = new VerifiedContextMaterial({
    trustBundle: { trust_revision: "1" },
    effectiveAction: material.effective_action,
    resourceDescriptor: material.resource_descriptor,
    declaredFields: [],
    policyRevision: "1",
    trustRevision: "1",
    expectedResourceInstanceDigest: null,
  });
  return { material, verified };
}

test("portal operation and payload preimages are closed domain-separated digests", () => {
  const expectedOperation = domainDigestJson(OPERATION_DIGEST_DOMAIN, {
    action: PORTAL_VIEW_ACTION,
    resource_type: PORTAL_VIEW_RESOURCE_TYPE,
    resource_id: "portal-view-identity",
    view_id: "identity",
  });
  assert.equal(portalOperationDigest("identity"), expectedOperation);
  assert.equal(portalResourceId("identity"), "portal-view-identity");
  assert.equal(portalOperationDigest("organization"), domainDigestJson(OPERATION_DIGEST_DOMAIN, {
    action: PORTAL_VIEW_ACTION,
    resource_type: PORTAL_VIEW_RESOURCE_TYPE,
    resource_id: "portal-view-organization",
    view_id: "organization",
  }));
  assert.notEqual(portalOperationDigest("identity"), portalOperationDigest("organization"));
  assert.notEqual(
    domainDigestJson(OPERATION_DIGEST_DOMAIN, {
      action: "urn:omni:action:foundation.portal:view.write",
      resource_type: PORTAL_VIEW_RESOURCE_TYPE,
      resource_id: "portal-view-identity",
      view_id: "identity",
    }),
    portalOperationDigest("identity"),
  );
  const expectedPayload = domainDigestJson(PAYLOAD_DIGEST_DOMAIN, { view_id: "identity" });
  assert.equal(portalPayloadDigest("identity"), expectedPayload);
  assert.notEqual(portalPayloadDigest("identity"), portalPayloadDigest("organization"));
  assert.notEqual(portalOperationDigest("identity"), portalPayloadDigest("identity"));
  const manual = "sha256:" + createHash("sha256")
    .update(Buffer.concat([
      Buffer.from(PAYLOAD_DIGEST_DOMAIN, "utf8"),
      Buffer.from([0]),
      Buffer.from(canonicalize({ view_id: "identity" })),
    ]))
    .digest("hex");
  assert.equal(portalPayloadDigest("identity"), manual);
});

test("authorization scope binds material, resource facts, freshness and deadlines", () => {
  const { verified } = materialFixture();
  const scope = buildPortalAuthorizationScope({
    viewId: "identity",
    material: verified,
    effectiveNow: EFFECTIVE_NOW,
    ttlSeconds: 30,
  });
  assert.equal(scope.schema, "omni.foundation.authorization-scope.v1");
  assert.equal(scope.contract_version, "1.0");
  assert.equal(scope.action, PORTAL_VIEW_ACTION);
  assert.deepEqual(scope.resource, {
    resource_type: PORTAL_VIEW_RESOURCE_TYPE,
    selector: { kind: "COLLECTION", resource_instance_digest: null },
  });
  assert.equal(scope.data_scope, null);
  assert.equal(scope.data_scope_digest, null);
  assert.equal(scope.field_projection, null);
  assert.equal(scope.field_projection_digest, null);
  assert.equal(scope.effective_freshness_class, "LOCAL_READ");
  assert.equal(scope.approval_required, false);
  assert.equal(scope.not_after, "2026-12-31T12:00:30.000Z");
  assert.equal(scope.operation_digest, portalOperationDigest("identity"));
  assert.equal(scope.request_payload_digest, portalPayloadDigest("identity"));
  assert.equal(
    scope.resource_attribute_digest,
    resourceFactsDigest(
      { resource_id: "portal-view-identity", version: "1", attributes: {} },
      { resourceDescriptor: verified.resourceDescriptor },
    ),
  );
  assert.equal(scope.parent_scope_digest, null);
  validateAuthorizationScope(scope, {
    effectiveAction: verified.effectiveAction,
    resourceDescriptor: verified.resourceDescriptor,
    declaredFields: verified.declaredFields,
    expectedResourceInstanceDigest: null,
  });
  assert.throws(() => buildPortalAuthorizationScope({
    viewId: "identity",
    material: verified,
    effectiveNow: EFFECTIVE_NOW,
    ttlSeconds: 0,
  }), (error) => error instanceof HttpError);
  assert.throws(() => buildPortalAuthorizationScope({
    viewId: "identity",
    material: verified,
    effectiveNow: EFFECTIVE_NOW,
    ttlSeconds: 121,
  }), (error) => error instanceof HttpError);

  // Derived or widened scope shapes are rejected by the frozen validator.
  const withDerived = { ...scope, scope_digest: "sha256:" + "a".repeat(64) };
  assert.throws(() => validateAuthorizationScope(withDerived, {
    effectiveAction: verified.effectiveAction,
    resourceDescriptor: verified.resourceDescriptor,
    declaredFields: [],
    expectedResourceInstanceDigest: null,
  }));
  const emptyOperation = { ...scope, operation_digest: "" };
  assert.throws(() => validateAuthorizationScope(emptyOperation, {
    effectiveAction: verified.effectiveAction,
    resourceDescriptor: verified.resourceDescriptor,
    declaredFields: [],
    expectedResourceInstanceDigest: null,
  }));
  const undeclaredProjection = {
    ...scope,
    field_projection: { fields: ["undeclared_field"] },
    field_projection_digest: "sha256:" + "b".repeat(64),
  };
  assert.throws(() => validateAuthorizationScope(undeclaredProjection, {
    effectiveAction: verified.effectiveAction,
    resourceDescriptor: verified.resourceDescriptor,
    declaredFields: [],
    expectedResourceInstanceDigest: null,
  }));
  const mismatchedMaterial = {
    effectiveAction: { ...verified.effectiveAction, action: "urn:omni:action:foundation.portal:view.write" },
    resourceDescriptor: verified.resourceDescriptor,
    declaredFields: [],
    expectedResourceInstanceDigest: null,
  };
  assert.throws(() => buildPortalAuthorizationScope({
    viewId: "identity",
    material: mismatchedMaterial,
    effectiveNow: EFFECTIVE_NOW,
    ttlSeconds: 30,
  }), (error) => error instanceof HttpError && error.status === 503);

  const binding = buildPortalRequestBinding({
    viewId: "identity",
    viewApiBaseUrl: "https://view-api.foundation.invalid",
    operationDigest: String(scope.operation_digest),
  });
  assert.equal(binding.binding.operation_digest, scope.operation_digest);
});

test("request binding rebuilds exactly and detects any byte-level mutation", () => {
  const { verified } = materialFixture();
  const scope = buildPortalAuthorizationScope({
    viewId: "organization",
    material: verified,
    effectiveNow: EFFECTIVE_NOW,
    ttlSeconds: 30,
  });
  const { binding, uri } = buildPortalRequestBinding({
    viewId: "organization",
    viewApiBaseUrl: "https://view-api.foundation.invalid",
    operationDigest: String(scope.operation_digest),
  });
  assert.equal(uri, "https://view-api.foundation.invalid/views/organization");
  assert.deepEqual(binding, buildRequestBinding({
    method: "GET",
    uri,
    body: HttpBody.create(new Uint8Array(0), null),
    semanticHeaders: { accept: ["application/json"] },
    operationDigest: String(scope.operation_digest),
  }));
  const digest = requestBindingDigest(binding);
  const requestBytes = {
    method: "GET",
    uri,
    body: HttpBody.create(new Uint8Array(0), null),
    semanticHeaders: { accept: ["application/json"] },
    operationDigest: String(scope.operation_digest),
  };
  assert.equal(verifyRequestBinding(binding, requestBytes), digest);
  assert.equal(requestBindingDigest(buildRequestBinding(requestBytes)), digest);

  const mutations = [
    { ...requestBytes, uri: `${uri}?extra=1` },
    { ...requestBytes, uri: "https://view-api.foundation.invalid/views/identity" },
    { ...requestBytes, method: "POST" },
    {
      ...requestBytes,
      body: HttpBody.create(Buffer.from("{}"), "application/json"),
      semanticHeaders: { accept: ["application/json"], "content-type": ["application/json"] },
    },
    { ...requestBytes, semanticHeaders: { accept: ["application/json", "text/plain"] } },
    { ...requestBytes, semanticHeaders: { accept: ["application/json"], "x-extra": ["1"] } },
    { ...requestBytes, operationDigest: portalOperationDigest("identity") },
  ];
  for (const mutated of mutations) {
    assert.throws(() => verifyRequestBinding(binding, mutated), undefined, JSON.stringify(mutated.uri));
  }
  assert.throws(() => buildRequestBinding({
    ...requestBytes,
    semanticHeaders: { accept: ["application/json"], authorization: ["Bearer value"] },
  }));
  assert.throws(() => buildRequestBinding({
    ...requestBytes,
    semanticHeaders: { accept: ["Bearer raw-token-value"] },
  }));
});

test("portal scope and binding verify through the frozen ContextEnvelope parser", async () => {
  const { generateKeyPairSync } = await import("node:crypto");
  const { verified } = materialFixture();
  const scope = buildPortalAuthorizationScope({
    viewId: "identity",
    material: verified,
    effectiveNow: EFFECTIVE_NOW,
    ttlSeconds: 30,
  });
  const { binding } = buildPortalRequestBinding({
    viewId: "identity",
    viewApiBaseUrl: "https://view-api.foundation.invalid",
    operationDigest: String(scope.operation_digest),
  });
  const signing = generateKeyPairSync("ed25519");
  const publicJwk = signing.publicKey.export({ format: "jwk" });
  const privateJwk = signing.privateKey.export({ format: "jwk" });
  const publicKey = { kty: "OKP", crv: "Ed25519", x: publicJwk.x };
  const kid = "context-key";
  const thumbprint = publicKeyThumbprint(publicKey);
  void thumbprint;
  const principal = {
    schema: "omni.foundation.principal-context.v1",
    contract_version: "1.0",
    tenant_id: "tenant-t10",
    caller_id: "caller_portal",
    actor_kind: "CALLER_ONLY",
    client: { client_id: "portal-bff", mapping_id: "mapping-a" },
    end_user: null,
    extensions: {},
  };
  const principalDigest = principalContextDigest(principal);
  const execution = {
    schema: "omni.foundation.execution-context.v1",
    contract_version: "1.0",
    principal_digest: principalDigest,
    session: null,
    delegation: null,
    assertion_reference: null,
    identity_revision: "1",
    identity_epoch: "0",
    extensions: {},
  };
  const actor = {
    schema: "omni.foundation.actor-context.v1",
    contract_version: "1.0",
    principal,
    execution,
    principal_digest: principalDigest,
    execution_context_digest: executionContextDigest(execution),
  };
  const iat = Math.floor(EFFECTIVE_NOW.getTime() / 1000);
  const traceparent = generateTraceparent();
  const payload = {
    schema: "omni.foundation.context-envelope.v1",
    iss: "https://workloads.foundation.test/portal-bff",
    sub: "portal-bff",
    aud: "https://portal-bff-api.foundation.test",
    iat,
    nbf: iat,
    exp: iat + 30,
    not_after: scope.not_after,
    jti: "jti_0123456789abcdef0123456789abcdef",
    actor,
    assertion_digest: null,
    authorization_scope: scope,
    request_binding: binding,
    policy_revision: "1",
    trust_revision: "1",
    identity_revision: "1",
    fence_epoch: null,
    hop: 0,
    parent_envelope_digest: null,
    traceparent,
    extensions: {},
  };
  const envelope = signContextEnvelope(payload, {
    privateKeyJwk: { kty: "OKP", crv: "Ed25519", x: publicJwk.x, d: privateJwk.d },
    kid,
  });
  const verifiedEnvelope = verifyContextEnvelope(envelope, {
    trustView: { getContextEnvelopeKey: (requestedKid) => {
      assert.equal(requestedKid, kid);
      return publicKey;
    } },
    effectiveAction: verified.effectiveAction,
    resourceDescriptor: verified.resourceDescriptor,
    declaredFields: [],
    expectedIssuer: "https://workloads.foundation.test/portal-bff",
    expectedWorkloadId: "portal-bff",
    expectedAudience: "https://portal-bff-api.foundation.test",
    effectiveNow: NOW,
  });
  assert.equal(verifiedEnvelope.requestBindingDigest, requestBindingDigest(binding));
  assert.equal(verifiedEnvelope.payload.traceparent, traceparent);
  assert.throws(() => verifyRequestBinding(binding, {
    method: "GET",
    uri: `${binding.uri}?tampered=1`,
    body: HttpBody.create(new Uint8Array(0), null),
    semanticHeaders: { accept: ["application/json"] },
    operationDigest: String(scope.operation_digest),
  }));
});
