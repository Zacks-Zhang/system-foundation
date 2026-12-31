#!/usr/bin/env node
// Node SDK (@foundation/sdk-node) joint-acceptance consumer.
//
// Exercises the real Node FS-02 public API against the real isolated
// Keycloak/PostgreSQL/Trust/View API stack: OIDC RS256 verification through
// the real Keycloak JWKS and the real T10 FoundationMappingSource, real
// ActorAssertion verification against the published TrustBundle, ContextFactory
// create/verify with real 0600 key material, real HTTP calls to the T10 View
// API, and the real PostgreSQL ReplayGuard store shared with the Python SDK.
//
// Only relative imports of the built portals/SDKs and node:* built-ins are
// used; no npm dependency is added. Reports contain only safe digests, counts
// and stable error codes; tokens, cookies, secrets, private keys and raw
// subjects never enter reports or logs.

import { createHash, randomBytes, createPrivateKey, createPublicKey } from "node:crypto";
import { chmodSync, closeSync, fstatSync, lstatSync, mkdirSync, openSync, readFileSync, readSync, statSync, writeFileSync } from "node:fs";
import http from "node:http";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import * as sdkNode from "../../sdks/node/dist/index.js";
import * as sdkCore from "../../sdks/typescript/dist/index.js";
import * as bff from "../../portal/bff/dist/index.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, "../..");
const API_AUDIENCE = "https://foundation-api.foundation.test";
const WORKLOAD_ISSUER = "https://workloads.foundation.test/portal-bff";
const WORKLOAD_ID = "portal-bff";
const PORTAL_VIEW_ACTION = "urn:omni:action:foundation.portal:view.read";
const PORTAL_VIEW_RESOURCE_TYPE = "urn:omni:resource:foundation.portal:view";
const OPERATION_DIGEST_DOMAIN = "omni.foundation.portal-operation.v1";
const PAYLOAD_DIGEST_DOMAIN = "omni.foundation.portal-payload.v1";
const REPLAY_NAMESPACE = "context_envelope_jti";
const UNCOVERED = [
  "Policy/PEP/DataScope/Decision, PolicyBundle and EffectiveActionDescriptor compilation/signing",
  "real SDK Runtime bootstrap/attestation/snapshot/readiness (BootstrapAuthority fails closed)",
  "production KMS/HSM, remote signing, TLS, HA, PITR, deployment and GA",
  "production IdentitySnapshot and signed mapping snapshots",
  "delegation, ContextEnvelope attenuation/multi-hop and AsyncContextRecord",
  "production HTTP/MCP/WS transport adapters and Collector/OTel",
];

function fail(message) {
  throw new Error(message);
}

function sdkVersion() {
  const manifest = JSON.parse(readFileSync(path.join(REPO_ROOT, "sdks/node/package.json"), "utf8"));
  return String(manifest.version);
}

function readProtectedJson(filePath, label) {
  let metadata;
  try {
    metadata = lstatSync(filePath);
  } catch {
    fail(`${label} is unavailable`);
  }
  if (metadata.isSymbolicLink()) fail(`${label} is a symbolic link`);
  if (!metadata.isFile()) fail(`${label} must be a regular file`);
  if ((metadata.mode & 0o777) !== 0o600) fail(`${label} must have mode 0600`);
  const descriptor = openSync(filePath, "r");
  try {
    const stat = fstatSync(descriptor);
    if (stat.size <= 0 || stat.size > 1_048_576) fail(`${label} size is outside the allowed range`);
    const buffer = Buffer.alloc(stat.size + 1);
    const read = readSync(descriptor, buffer, 0, buffer.length, null);
    return JSON.parse(buffer.subarray(0, read).toString("utf8"));
  } finally {
    closeSync(descriptor);
  }
}

function readSecret(filePath) {
  return readProtectedJsonText(filePath);
}

function readProtectedJsonText(filePath) {
  const metadata = statSync(filePath);
  if (!metadata.isFile() || (metadata.mode & 0o777) !== 0o600) fail("secret file must be a 0600 regular file");
  return readFileSyncRaw(filePath).replace(/\r?\n$/, "");
}

function readFileSyncRaw(filePath) {
  const descriptor = openSync(filePath, "r");
  try {
    const stat = fstatSync(descriptor);
    if (stat.size <= 0 || stat.size > 4096) fail("secret file size is outside the allowed range");
    const buffer = Buffer.alloc(stat.size);
    const read = readSync(descriptor, buffer, 0, buffer.length, null);
    return buffer.subarray(0, read).toString("utf8");
  } finally {
    closeSync(descriptor);
  }
}

function writeProtected(filePath, content) {
  writeFileSync(filePath, content, { encoding: "utf8", mode: 0o600 });
  chmodSync(filePath, 0o600);
}

function stateDir(directory) {
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  chmodSync(directory, 0o700);
  return directory;
}

function b64url(data) {
  return Buffer.from(data).toString("base64url");
}

function decodeJwtSegment(segment) {
  return sdkCore.parseJson(new Uint8Array(Buffer.from(segment, "base64url")));
}

function tamperCompact(compact) {
  const parts = compact.split(".");
  if (parts.length !== 3 || parts[2].length < 2) fail("compact JWS is malformed");
  const index = Math.floor(parts[2].length / 2);
  const replacement = parts[2][index] !== "A" ? "A" : "B";
  parts[2] = parts[2].slice(0, index) + replacement + parts[2].slice(index + 1);
  return parts.join(".");
}

function httpRequest(host, port, method, target, headers = [], body = null, timeoutMs = 20000) {
  return new Promise((resolve, reject) => {
    const request = http.request(
      { host, port, method, path: target, headers: Object.fromEntries(headers), agent: false },
      (response) => {
        const chunks = [];
        response.on("data", (chunk) => chunks.push(Buffer.from(chunk)));
        response.on("end", () => {
          const raw = response.rawHeaders;
          const pairs = [];
          for (let index = 0; index < raw.length; index += 2) pairs.push([raw[index], raw[index + 1]]);
          resolve({ status: response.statusCode ?? 0, headers: pairs, body: Buffer.concat(chunks) });
        });
        response.on("error", reject);
      },
    );
    request.setTimeout(timeoutMs, () => request.destroy(new Error("http timeout")));
    request.on("error", reject);
    if (body !== null) request.write(body);
    request.end();
  });
}

function headerValues(response, name) {
  return response.headers.filter(([key]) => key.toLowerCase() === name.toLowerCase()).map(([, value]) => value);
}

function headerValue(response, name) {
  return headerValues(response, name)[0] ?? null;
}

async function postForm(url, form) {
  const parsed = new URL(url);
  const response = await httpRequest(
    parsed.hostname,
    Number(parsed.port || 80),
    "POST",
    `${parsed.pathname}${parsed.search}`,
    [["Content-Type", "application/x-www-form-urlencoded"], ["Accept", "application/json"]],
    Buffer.from(new URLSearchParams(form).toString(), "utf8"),
  );
  if (response.status !== 200) fail(`Keycloak token request failed with HTTP ${response.status}`);
  const payload = JSON.parse(response.body.toString("utf8"));
  if (typeof payload.access_token !== "string" || payload.access_token.length === 0) fail("token payload is malformed");
  return payload;
}

async function passwordToken(state, clientId, secretFile, username, password, scope) {
  const secret = readSecret(secretFile);
  return postForm(`${state.issuer}/protocol/openid-connect/token`, {
    grant_type: "password",
    client_id: clientId,
    client_secret: secret,
    username,
    password,
    scope,
  });
}

async function clientCredentialsToken(state, clientId, secretFile) {
  const secret = readSecret(secretFile);
  const payload = await postForm(`${state.issuer}/protocol/openid-connect/token`, {
    grant_type: "client_credentials",
    client_id: clientId,
    client_secret: secret,
  });
  return String(payload.access_token);
}

async function httpGetJson(url, headers = []) {
  const parsed = new URL(url);
  const response = await httpRequest(
    parsed.hostname,
    Number(parsed.port || 80),
    "GET",
    `${parsed.pathname}${parsed.search}`,
    headers,
  );
  return response;
}

function loadActorKey(filePath) {
  const document = readProtectedJson(filePath, "actor key file");
  const keys = Object.keys(document).sort().join(",");
  if (keys !== "crv,d,kty,x") fail("actor key file must contain exactly kty, crv, x and d");
  if (document.kty !== "OKP" || document.crv !== "Ed25519") fail("actor key file must be an Ed25519 OKP JWK");
  const privateKey = createPrivateKey({ key: { kty: "OKP", crv: "Ed25519", x: document.x, d: document.d }, format: "jwk" });
  const derived = createPublicKey(privateKey).export({ format: "jwk" });
  if (derived.x !== document.x) fail("actor key private member does not match its public key");
  return { privateJwk: { kty: "OKP", crv: "Ed25519", x: document.x, d: document.d } };
}

function traceparent() {
  let traceId = randomBytes(16).toString("hex");
  let parentId = randomBytes(8).toString("hex");
  while (traceId === "0".repeat(32)) traceId = randomBytes(16).toString("hex");
  while (parentId === "0".repeat(16)) parentId = randomBytes(8).toString("hex");
  return `00-${traceId}-${parentId}-01`;
}

function deadlineFor(clock, timeoutMs = 5000) {
  return sdkNode.Deadline.fromTimeoutMs(timeoutMs, { monotonicNowNs: clock.monotonic() });
}

async function errorCodeOf(operation) {
  try {
    await operation();
  } catch (error) {
    const code = sdkNode.errorCodeOf(error);
    if (code) return code;
    if (error instanceof sdkCore.ContractError) return String(error.error_code);
    throw error;
  }
  throw new Error("operation unexpectedly passed");
}

function jwksRsaThumbprint(jwks, kid) {
  const keys = jwks && Array.isArray(jwks.keys) ? jwks.keys : [];
  const matching = keys.filter((key) => key && key.kid === kid);
  if (matching.length !== 1) fail("ID token signing key is missing from the real JWKS");
  const key = matching[0];
  const canonical = sdkCore.canonicalize({ e: key.e, kty: "RSA", n: key.n });
  return createHash("sha256").update(Buffer.from(canonical)).digest("base64url");
}

function buildActorAssertionBody(state, inputs, identity, subjectDigest, keyThumbprint) {
  const session = inputs.session;
  return {
    schema: "omni.foundation.actor-assertion.v1",
    contract_version: "1.0",
    assertion_id: inputs.assertion_id,
    issuer: state.actor_issuer,
    audience: [state.api_audience],
    actor: {
      schema: "omni.foundation.assertion-actor-context.v1",
      contract_version: "1.0",
      principal: structuredClone(identity.principal),
      execution_facts: {
        schema: "omni.foundation.assertion-execution-facts.v1",
        contract_version: "1.0",
        principal_digest: identity.principalDigest,
        session: {
          session_id: session.session_id,
          session_epoch: String(session.session_epoch),
          session_revision: String(session.session_revision),
          state: "ACTIVE",
        },
        delegation: null,
        identity_revision: identity.identityRevision,
        identity_epoch: identity.identityEpoch,
        extensions: {},
      },
      principal_digest: identity.principalDigest,
    },
    issued_at: inputs.assertion_issued_at,
    not_before: inputs.assertion_not_before,
    expires_at: inputs.assertion_expires_at,
    verification_evidence: {
      method: "BFF_SESSION",
      verified_at: inputs.assertion_verified_at,
      issuer: state.issuer,
      subject_digest: subjectDigest,
      key_thumbprint: keyThumbprint,
      source_request_id: inputs.source_request_id,
      evidence_extensions: {},
    },
  };
}

function buildScope(material, notAfter) {
  const resourceId = "portal-view-identity";
  const resourceAttributeDigest = sdkCore.resourceFactsDigest(
    { resource_id: resourceId, version: "1", attributes: {} },
    { resourceDescriptor: material.resourceDescriptor },
  );
  const operationDigest =
    "sha256:" +
    createHash("sha256")
      .update(Buffer.concat([
        Buffer.from(OPERATION_DIGEST_DOMAIN, "utf8"),
        Buffer.from([0]),
        Buffer.from(sdkCore.canonicalize({
          action: PORTAL_VIEW_ACTION,
          resource_type: PORTAL_VIEW_RESOURCE_TYPE,
          resource_id: resourceId,
          view_id: "identity",
        })),
      ]))
      .digest("hex");
  const payloadDigest =
    "sha256:" +
    createHash("sha256")
      .update(Buffer.concat([
        Buffer.from(PAYLOAD_DIGEST_DOMAIN, "utf8"),
        Buffer.from([0]),
        Buffer.from(sdkCore.canonicalize({ view_id: "identity" })),
      ]))
      .digest("hex");
  const scope = {
    schema: "omni.foundation.authorization-scope.v1",
    contract_version: "1.0",
    action: PORTAL_VIEW_ACTION,
    resource: {
      resource_type: PORTAL_VIEW_RESOURCE_TYPE,
      selector: { kind: "COLLECTION", resource_instance_digest: null },
    },
    data_scope: null,
    data_scope_digest: null,
    field_projection: null,
    field_projection_digest: null,
    effective_freshness_class: "LOCAL_READ",
    approval_required: false,
    not_after: notAfter,
    operation_digest: operationDigest,
    request_payload_digest: payloadDigest,
    resource_attribute_digest: resourceAttributeDigest,
    parent_scope_digest: null,
  };
  sdkCore.validateAuthorizationScope(scope, {
    effectiveAction: material.effectiveAction,
    resourceDescriptor: material.resourceDescriptor,
    declaredFields: material.declaredFields,
    expectedResourceInstanceDigest: material.expectedResourceInstanceDigest,
  });
  return scope;
}

function buildBinding(viewOrigin, operationDigest) {
  const uri = `${viewOrigin.replace(/\/$/, "")}/views/identity`;
  const binding = sdkCore.buildRequestBinding({
    method: "GET",
    uri,
    body: sdkCore.HttpBody.create(new Uint8Array(0), null),
    semanticHeaders: { accept: ["application/json"] },
    operationDigest,
  });
  return { binding, uri };
}

function makeDatabase(state) {
  return new bff.PortalDatabase({
    host: String(state.database.host),
    port: Number(state.database.port),
    name: String(state.database.name),
    user: "foundation_core_app",
    passwordFile: String(state.database.password_file),
    sslmode: "disable",
    connectTimeoutSeconds: 10,
    statementTimeoutMs: 60000,
  });
}

function makeRuntime(state, db, effectiveNow) {
  const manifest = bff.loadManifestFile(state.bff_manifest_file, {
    label: "BFF manifest",
    expectedModuleId: WORKLOAD_ID,
    expectedWorkloadId: WORKLOAD_ID,
    expectedWorkloadIssuer: WORKLOAD_ISSUER,
    expectedAudience: API_AUDIENCE,
  });
  const dir = stateDir(path.join(String(state.workdir), "node-consumer-state"));
  return bff.buildSdkRuntime({
    profile: "isolated-test",
    serviceId: WORKLOAD_ID,
    workloadId: WORKLOAD_ID,
    workloadIssuer: WORKLOAD_ISSUER,
    workloadKid: String(state.workload_kid),
    workloadKeyFile: String(state.workload_key_file),
    manifest,
    core: {
      bootstrapUri: "https://core.foundation.invalid/bootstrap",
      attestationUri: "https://core.foundation.invalid/attestation",
      snapshotUri: "https://core.foundation.invalid/snapshot",
    },
    trustDomain: String(state.trust_domain),
    rootPinFile: String(state.root_pin_file),
    minTrustRevision: String(state.min_trust_revision),
    trustEpoch: String(state.trust_epoch),
    stateDir: dir,
    db,
    tenantId: String(state.tenant_id),
  });
}

async function loadTrust(state, db, runtime, effectiveNow) {
  return bff.loadTrustContext(db, {
    tenantId: String(state.tenant_id),
    trustDomain: String(state.trust_domain),
    pin: runtime.rootPin,
    minTrustRevision: String(state.min_trust_revision),
    effectiveNow,
  });
}

function loadMaterial(state, trust, effectiveNow) {
  const loaded = bff.loadPortalMaterialFile(state.material_file, { expectedTrustRevision: trust.trustRevision });
  return bff.buildVerifiedContextMaterial(loaded, trust.trustBundle, {
    effectiveNow,
    expectedTrustRevision: trust.trustRevision,
  });
}

function recordingReplayStore(store, binding) {
  return {
    binding,
    productionBacked: true,
    persistentCrossInstance: true,
    atomic: true,
    recorded: [],
    async consume(namespace, key, bindingDigest, ttlMs, options) {
      try {
        const disposition = await store.consume(namespace, key, bindingDigest, ttlMs, options);
        this.recorded.push({ namespace, key, binding_digest: bindingDigest, disposition });
        return disposition;
      } catch (error) {
        this.recorded.push({ namespace, key, binding_digest: bindingDigest, disposition: "error" });
        throw error;
      }
    },
  };
}

async function runReport(state, inputs, { skipHttp = false } = {}) {
  const db = makeDatabase(state);
  const clock = new bff.PortalClock();
  const now0 = clock.now();
  const runtime = makeRuntime(state, db, now0);
  const trust = await loadTrust(state, db, runtime, now0);
  const material = loadMaterial(state, trust, now0);
  const issuer = String(state.issuer);
  const jwksUrl = `${issuer}/protocol/openid-connect/certs`;
  const consumerClientId = String(state.consumer_client_id);
  const claimsScope = String(state.claims_scope_name);
  const password = readSecret(String(state.user_password_file));
  const unmappedPassword = readSecret(String(state.unmapped_user_password_file));

  const oidcConfig = new sdkNode.OidcTrustConfig({
    issuer,
    allowedAudiences: [API_AUDIENCE],
    allowedClientIds: [consumerClientId, String(state.no_audience_client_id)],
    jwksUrl,
    forTestsOnly: true,
    timeoutSeconds: 5,
    refreshCooldownSeconds: 1,
  });
  const verifier = new sdkNode.IdentityVerifier({
    oidcTrust: [oidcConfig],
    jwksFetcher: new bff.NodeJwksFetcher(),
  });

  const claimsToken = await passwordToken(
    state,
    consumerClientId,
    String(state.consumer_client_secret_file),
    String(state.username),
    password,
    `openid ${claimsScope}`,
  );
  const noClaimsToken = await passwordToken(
    state,
    consumerClientId,
    String(state.consumer_client_secret_file),
    String(state.username),
    password,
    "openid",
  );

  function tokenClaims(token) {
    const payload = decodeJwtSegment(token.access_token.split(".")[1]);
    return {
      groups: Object.hasOwn(payload, "groups"),
      realm_access: Object.hasOwn(payload, "realm_access"),
      resource_access: Object.hasOwn(payload, "resource_access"),
    };
  }

  function mappingSource(subject, digest) {
    return new bff.FoundationMappingSource(
      db,
      {
        tenantId: String(state.tenant_id),
        callerId: String(state.portal_caller_id),
        foundationClientId: consumerClientId,
        membershipId: null,
        issuer,
      },
      subject,
      digest,
    );
  }

  async function verifyUserToken(token) {
    const idPayload = decodeJwtSegment(token.id_token.split(".")[1]);
    const subject = String(idPayload.sub);
    const digest = sdkCore.externalSubjectDigest({ issuer, subject });
    return verifier.verify(
      sdkNode.OidcCredential.fromString(String(token.access_token)),
      new sdkNode.OidcIdentityExpectation({
        issuer,
        audience: API_AUDIENCE,
        tenantId: String(state.tenant_id),
        expectedActorKind: "END_USER",
        effectiveNow: clock.now(),
        mappingSource: mappingSource(subject, digest),
        sourceRequestId: inputs.source_request_id,
      }),
      { deadline: deadlineFor(clock), cancellation: new sdkNode.Cancellation() },
    );
  }

  function oidcCase(identity, claims) {
    return {
      accept: true,
      method: identity.method,
      actor_kind: identity.actorKind,
      principal_digest: identity.principalDigest,
      external_subject_digest: identity.externalSubjectDigest,
      identity_revision: identity.identityRevision,
      identity_epoch: identity.identityEpoch,
      verified_kid: identity.verifiedKid,
      key_thumbprint: identity.keyThumbprint,
      claims,
    };
  }

  const oidcClaims = await verifyUserToken(claimsToken);
  const oidcNoClaims = await verifyUserToken(noClaimsToken);
  const claimsFields = oidcCase(oidcClaims, tokenClaims(claimsToken));
  const noClaimsFields = oidcCase(oidcNoClaims, tokenClaims(noClaimsToken));

  const idPayloadClaims = decodeJwtSegment(claimsToken.id_token.split(".")[1]);
  const tamperedToken = tamperCompact(String(claimsToken.access_token));
  const tamperedCode = await errorCodeOf(() =>
    verifier.verify(
      sdkNode.OidcCredential.fromString(tamperedToken),
      new sdkNode.OidcIdentityExpectation({
        issuer,
        audience: API_AUDIENCE,
        tenantId: String(state.tenant_id),
        expectedActorKind: "END_USER",
        effectiveNow: clock.now(),
        mappingSource: mappingSource(
          String(idPayloadClaims.sub),
          sdkCore.externalSubjectDigest({ issuer, subject: String(idPayloadClaims.sub) }),
        ),
      }),
      { deadline: deadlineFor(clock), cancellation: new sdkNode.Cancellation() },
    ),
  );
  const wrongAudienceToken = await clientCredentialsToken(
    state,
    String(state.no_audience_client_id),
    String(state.no_audience_client_secret_file),
  );
  const wrongAudienceCode = await errorCodeOf(() =>
    verifier.verify(
      sdkNode.OidcCredential.fromString(wrongAudienceToken),
      new sdkNode.OidcIdentityExpectation({
        issuer,
        audience: API_AUDIENCE,
        tenantId: String(state.tenant_id),
        expectedActorKind: "CALLER_ONLY",
        effectiveNow: clock.now(),
        mappingSource: mappingSource("unused", sdkCore.externalSubjectDigest({ issuer, subject: "unused" })),
      }),
      { deadline: deadlineFor(clock), cancellation: new sdkNode.Cancellation() },
    ),
  );
  const unmappedToken = await passwordToken(
    state,
    consumerClientId,
    String(state.consumer_client_secret_file),
    String(state.unmapped_username),
    unmappedPassword,
    "openid",
  );
  const unmappedCode = await errorCodeOf(() => verifyUserToken(unmappedToken));

  const jwksResponse = await httpGetJson(jwksUrl, [["Accept", "application/json"]]);
  if (jwksResponse.status !== 200) fail("real JWKS endpoint did not return 200");
  const jwksDocument = sdkCore.parseJson(new Uint8Array(jwksResponse.body));
  const idHeader = decodeJwtSegment(claimsToken.id_token.split(".")[0]);
  const keyThumbprint = jwksRsaThumbprint(jwksDocument, String(idHeader.kid));
  const subjectDigest = sdkCore.externalSubjectDigest({
    issuer,
    subject: String(idPayloadClaims.sub),
  });
  const actorKey = loadActorKey(String(state.actor_key_file));
  const assertionBody = buildActorAssertionBody(state, inputs, oidcClaims, subjectDigest, keyThumbprint);
  const signedAssertion = sdkCore.signActorAssertion(assertionBody, {
    privateKeyJwk: actorKey.privateJwk,
    kid: String(state.actor_kid),
    typ: "omni-foundation-actor-assertion+jws",
  });

  const identityVerifier = new sdkNode.IdentityVerifier({});
  async function verifyAssertion(assertion, effectiveNow) {
    const moment = effectiveNow ?? clock.now();
    return identityVerifier.verify(
      sdkNode.ActorAssertionCredential.fromObject(assertion),
      new sdkNode.ActorAssertionExpectation({
        expectedIssuer: String(state.actor_issuer),
        expectedAudiences: [API_AUDIENCE],
        effectiveNow: moment,
        trustMaterial: new sdkNode.TrustBundleMaterial(trust.trustBundle, { effectiveNow: moment }),
        sourceRequestId: inputs.source_request_id,
      }),
      { deadline: deadlineFor(clock), cancellation: new sdkNode.Cancellation() },
    );
  }

  const actorIdentity = await verifyAssertion(signedAssertion);
  const tamperedAssertion = structuredClone(signedAssertion);
  tamperedAssertion.signatures = [tamperCompact(signedAssertion.signatures[0])];
  const tamperedAssertionCode = await errorCodeOf(() => verifyAssertion(tamperedAssertion));
  const wrongIssuerBody = structuredClone(assertionBody);
  wrongIssuerBody.issuer = "https://actors.foundation.test/other";
  const wrongIssuerAssertion = sdkCore.signActorAssertion(wrongIssuerBody, {
    privateKeyJwk: actorKey.privateJwk,
    kid: String(state.actor_kid),
    typ: "omni-foundation-actor-assertion+jws",
  });
  const wrongIssuerCode = await errorCodeOf(() => verifyAssertion(wrongIssuerAssertion));
  const unknownKidAssertion = sdkCore.signActorAssertion(assertionBody, {
    privateKeyJwk: actorKey.privateJwk,
    kid: "unknown-actor-kid",
    typ: "omni-foundation-actor-assertion+jws",
  });
  const unknownKidCode = await errorCodeOf(() => verifyAssertion(unknownKidAssertion));

  const bootstrapErrorCode = await errorCodeOf(() =>
    runtime.bootstrapAuthority.bootstrap({}, { deadline: deadlineFor(clock), cancellation: new sdkNode.Cancellation() }),
  );

  const factory = new sdkNode.ContextFactory({
    config: runtime.config,
    signingKey: runtime.signingKey,
    materialSource: { currentMaterial: () => material },
  });
  const scope = buildScope(material, inputs.not_after);
  const { binding, uri } = buildBinding(String(inputs.view_api_origin), String(scope.operation_digest));
  const ttl = Number(inputs.ttl);
  const traceparentValue = traceparent();
  const envelope = await factory.create(actorIdentity, actorIdentity.actorContext, scope, binding, {
    audience: API_AUDIENCE,
    ttl,
    traceparent: traceparentValue,
    notAfter: inputs.not_after,
    deadline: deadlineFor(clock),
    cancellation: new sdkNode.Cancellation(),
  });
  const expectation = () =>
    new sdkNode.ContextVerifyExpectation({
      material,
      expectedIssuer: WORKLOAD_ISSUER,
      expectedWorkloadId: WORKLOAD_ID,
      expectedAudience: API_AUDIENCE,
      effectiveNow: clock.now(),
    });
  const verified = factory.verify(envelope, expectation());
  const payload = verified.payload;
  const envelopeFields = {
    created: true,
    verified: true,
    iss: String(payload.iss),
    aud: payload.aud,
    jti: String(payload.jti),
    iat: Number(payload.iat),
    exp: Number(payload.exp),
    not_after: String(payload.not_after),
    scope_digest: String(verified.scope.digest),
    request_binding_digest: String(verified.requestBindingDigest),
    raw_digest: String(verified.rawEnvelopeDigest),
    verified_kid: String(verified.verifiedKid),
    uri,
  };

  const replayStore = recordingReplayStore(runtime.replayStore, runtime.binding);
  const guard = new sdkNode.ReplayGuard(replayStore, { binding: runtime.binding, clock: runtime.clock });
  const consumeOptions = () => ({
    effectiveNow: clock.now(),
    deadline: deadlineFor(clock),
    cancellation: new sdkNode.Cancellation(),
  });
  let httpView;
  let httpReplay;
  let sharedCode;
  let sharedOwnerKey;
  if (skipHttp) {
    httpView = { status: null, view: null };
    httpReplay = { status: null, error_code: null };
    sharedCode = null;
    sharedOwnerKey = null;
  } else {
    const viewUrl = new URL(`${String(inputs.view_api_origin).replace(/\/$/, "")}/views/identity`);
    const viewResponse = await httpGetJson(viewUrl.toString(), [
      ["Omni-Foundation-Context", envelope],
      ["traceparent", traceparentValue],
      ["X-Request-Id", String(inputs.http_request_id)],
      ["Accept", "application/json"],
    ]);
    const viewDocument = viewResponse.body.length > 0 ? JSON.parse(viewResponse.body.toString("utf8")) : {};
    const replayResponse = await httpGetJson(viewUrl.toString(), [
      ["Omni-Foundation-Context", envelope],
      ["traceparent", traceparentValue],
      ["X-Request-Id", String(inputs.http_request_id)],
      ["Accept", "application/json"],
    ]);
    const replayDocument = replayResponse.body.length > 0 ? JSON.parse(replayResponse.body.toString("utf8")) : {};
    httpView = {
      status: viewResponse.status,
      view: typeof viewDocument.view === "object" && viewDocument.view !== null ? viewDocument.view : null,
    };
    httpReplay = {
      status: replayResponse.status,
      error_code: typeof replayDocument.error_code === "string" ? replayDocument.error_code : null,
    };
    sharedCode = await errorCodeOf(() => guard.consume(verified, verified.requestBinding, consumeOptions()));
    sharedOwnerKey = replayStore.recorded.length > 0 ? replayStore.recorded[replayStore.recorded.length - 1].key : null;
  }

  const envelope2 = await factory.create(actorIdentity, actorIdentity.actorContext, scope, binding, {
    audience: API_AUDIENCE,
    ttl,
    traceparent: traceparent(),
    notAfter: inputs.not_after,
    deadline: deadlineFor(clock),
    cancellation: new sdkNode.Cancellation(),
  });
  const verified2 = factory.verify(envelope2, expectation());
  const receipt = await guard.consume(verified2, verified2.requestBinding, consumeOptions());
  const ownerKey = replayStore.recorded[replayStore.recorded.length - 1].key;
  const duplicateCode = await errorCodeOf(() => guard.consume(verified2, verified2.requestBinding, consumeOptions()));

  const pinVerified = sdkNode.verifyBootstrapPin(runtime.rootPin, {
    trustBundle: trust.trustBundle,
    effectiveNow: clock.now(),
  });
  new sdkNode.TrustBundleMaterial(trust.trustBundle, { effectiveNow: clock.now() });

  const report = {
    schema: "foundation-integration.sdk-report.v1",
    sdk: { name: "@foundation/sdk-node", language: "node", version: sdkVersion() },
    cases: {
      oidc_claims: claimsFields,
      oidc_no_claims: noClaimsFields,
      oidc_tampered: { accept: false, error_code: tamperedCode },
      oidc_wrong_audience: { accept: false, error_code: wrongAudienceCode },
      oidc_unmapped_user: { accept: false, error_code: unmappedCode },
      actor_assertion: {
        accept: true,
        method: actorIdentity.method,
        actor_kind: actorIdentity.actorKind,
        principal_digest: actorIdentity.principalDigest,
        execution_context_digest: actorIdentity.executionContextDigest,
        assertion_digest: actorIdentity.assertionDigest,
        verified_kid: actorIdentity.verifiedKid,
      },
      actor_assertion_tampered: { accept: false, error_code: tamperedAssertionCode },
      actor_assertion_wrong_issuer: { accept: false, error_code: wrongIssuerCode },
      actor_assertion_unknown_kid: { accept: false, error_code: unknownKidCode },
      envelope: envelopeFields,
      http_view: httpView,
      http_replay: httpReplay,
      view_api_replay_shared: { accept: false, error_code: sharedCode },
      replay_guard: {
        first: {
          disposition: "new",
          receipt: {
            iss: receipt.iss,
            aud: receipt.aud,
            jti: receipt.jti,
            request_binding_digest: receipt.request_binding_digest,
            first_consumed_at: receipt.first_consumed_at,
            expires_at: receipt.expires_at,
            retain_until: receipt.retain_until,
          },
        },
        duplicate: { accept: false, error_code: duplicateCode },
        owner_key: ownerKey,
        namespace: REPLAY_NAMESPACE,
        local_read_consumed: receipt !== null,
      },
      trust: {
        pin_fields: Object.keys(runtime.rootPin.toWireObject()).length,
        pin_valid: true,
        bundle_valid: true,
        verified_kid: pinVerified.verifiedKid,
        root_digest: runtime.rootPin.rootDigest,
        bundle_content_digest: String(trust.trustBundle.content_digest),
        trust_revision: String(trust.trustRevision),
      },
      sdk_config: {
        constructed: true,
        production_ports: true,
        runtime_bootstrap_attempted: false,
        bootstrap_error_code: bootstrapErrorCode,
      },
      uncovered: UNCOVERED,
    },
  };
  const artifacts = {
    producer: "node",
    envelope,
    traceparent: traceparentValue,
    jti: String(payload.jti),
    scope_digest: String(verified.scope.digest),
    request_binding_digest: String(verified.requestBindingDigest),
    request_binding: verified.requestBinding,
    not_after: String(payload.not_after),
    exp: Number(payload.exp),
    owner_key: sharedOwnerKey,
  };
  return { report, artifacts, db };
}

async function runCross(state, inputs, external) {
  const db = makeDatabase(state);
  const clock = new bff.PortalClock();
  const runtime = makeRuntime(state, db, clock.now());
  const trust = await loadTrust(state, db, runtime, clock.now());
  const material = loadMaterial(state, trust, clock.now());
  const factory = new sdkNode.ContextFactory({
    config: runtime.config,
    signingKey: runtime.signingKey,
    materialSource: { currentMaterial: () => material },
  });
  const envelope = String(external.envelope);
  const verified = factory.verify(
    envelope,
    new sdkNode.ContextVerifyExpectation({
      material,
      expectedIssuer: WORKLOAD_ISSUER,
      expectedWorkloadId: WORKLOAD_ID,
      expectedAudience: API_AUDIENCE,
      effectiveNow: clock.now(),
    }),
  );
  const payload = verified.payload;
  const replayStore = recordingReplayStore(runtime.replayStore, runtime.binding);
  const guard = new sdkNode.ReplayGuard(replayStore, { binding: runtime.binding, clock: runtime.clock });
  let replayAccept = true;
  let replayCode = null;
  try {
    await guard.consume(verified, verified.requestBinding, {
      effectiveNow: clock.now(),
      deadline: deadlineFor(clock),
      cancellation: new sdkNode.Cancellation(),
    });
  } catch (error) {
    const code = sdkNode.errorCodeOf(error) || (error instanceof sdkCore.ContractError ? String(error.error_code) : "");
    if (!code) throw error;
    replayAccept = false;
    replayCode = code;
  }
  const ownerKey = replayStore.recorded.length > 0 ? replayStore.recorded[replayStore.recorded.length - 1].key : null;
  return {
    verifier: "node",
    producer: external.producer,
    verified: true,
    jti: String(payload.jti),
    scope_digest: String(verified.scope.digest),
    request_binding_digest: String(verified.requestBindingDigest),
    not_after: String(payload.not_after),
    exp: Number(payload.exp),
    replay: { accept: replayAccept, error_code: replayCode },
    owner_key: ownerKey,
    namespace: REPLAY_NAMESPACE,
  };
}

function parseArgs(argv) {
  const booleanFlags = new Set(["trust-only", "skip-http"]);
  const parsed = {};
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    if (!argument.startsWith("--")) fail("unknown argument");
    const key = argument.slice(2);
    if (booleanFlags.has(key)) {
      parsed[key] = true;
      continue;
    }
    const value = argv[index + 1];
    if (value === undefined) fail("missing argument value");
    parsed[key] = value;
    index += 1;
  }
  return parsed;
}

async function runTrustOnly(state) {
  const db = makeDatabase(state);
  const clock = new bff.PortalClock();
  const runtime = makeRuntime(state, db, clock.now());
  const trust = await loadTrust(state, db, runtime, clock.now());
  const pinVerified = sdkNode.verifyBootstrapPin(runtime.rootPin, {
    trustBundle: trust.trustBundle,
    effectiveNow: clock.now(),
  });
  new sdkNode.TrustBundleMaterial(trust.trustBundle, { effectiveNow: clock.now() });
  await db.close();
  return {
    pin_fields: Object.keys(runtime.rootPin.toWireObject()).length,
    pin_valid: true,
    bundle_valid: true,
    verified_kid: pinVerified.verifiedKid,
    root_digest: runtime.rootPin.rootDigest,
    bundle_content_digest: String(trust.trustBundle.content_digest),
    trust_revision: String(trust.trustRevision),
  };
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (!args.state) fail("--state is required");
  const state = readProtectedJson(args.state, "state file");
  if (args["trust-only"]) {
    const trust = await runTrustOnly(state);
    process.stdout.write(`${JSON.stringify({ trust })}\n`);
    return;
  }
  if (!args.input) fail("--input is required");
  const inputs = readProtectedJsonFile(args.input);
  if (args["verify-external"]) {
    const external = readProtectedJsonFile(args["verify-external"]);
    const cross = await runCross(state, inputs, external);
    const payload = JSON.stringify(cross);
    if (args["cross-out"]) writeProtected(args["cross-out"], `${payload}\n`);
    else process.stdout.write(`${payload}\n`);
    return;
  }
  const { report, artifacts, db } = await runReport(state, inputs, { skipHttp: Boolean(args["skip-http"]) });
  await db.close();
  const payload = JSON.stringify(report, null, 1);
  if (args.out) writeProtected(args.out, `${payload}\n`);
  else process.stdout.write(`${payload}\n`);
  if (args.artifacts) writeProtected(args.artifacts, `${JSON.stringify(artifacts)}\n`);
}

function readProtectedJsonFile(filePath) {
  const descriptor = openSync(filePath, "r");
  try {
    const stat = fstatSync(descriptor);
    if (stat.size <= 0 || stat.size > 1_048_576) fail("JSON file size is outside the allowed range");
    const buffer = Buffer.alloc(stat.size + 1);
    const read = readSync(descriptor, buffer, 0, buffer.length, null);
    return JSON.parse(buffer.subarray(0, read).toString("utf8"));
  } finally {
    closeSync(descriptor);
  }
}

main().catch((error) => {
  const code = error && typeof error.error_code === "string" ? error.error_code : "";
  process.stderr.write(
    `${JSON.stringify({ status: "error", error: error instanceof Error ? error.constructor.name : "error", code })}\n`,
  );
  process.exitCode = 1;
});
