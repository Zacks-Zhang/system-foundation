/**
 * FS-03 Node test support: real Ed25519 signed fixtures, a fake
 * PolicySnapshotSource, a runtime harness and the snapshots.json recipe
 * executor. Everything is built at test time from fixed test-only seeds and is
 * never production evidence; real Foundation online attestation and platform
 * interoperability stay UNCOVERED.
 */

import {
  createHash,
  createPrivateKey,
  createPublicKey,
  sign as cryptoSign,
  verify as cryptoVerify,
  generateKeyPairSync,
} from "node:crypto";
import { readFileSync } from "node:fs";

import {
  ContractError,
  HttpBody,
  buildRequestBinding,
  canonicalize,
  componentDigests,
  descriptorDigest,
  effectiveActionDigest,
  executionContextDigest,
  fieldProjectionDigest,
  manifestDigest,
  parseSnapshotTime,
  principalContextDigest,
  registrationCoverageDigest,
  resourceFactsDigest,
  signContextEnvelope,
  snapshotContentDigest,
  snapshotDomains,
  trustRootDigest,
  validateAuthorizationScope,
  validateResourceFacts,
  verifyContextEnvelope,
} from "@foundation/sdk-core";
import {
  BootstrapTrustPin,
  CoreEndpoint,
  EndpointPurpose,
  HttpLimits,
  KeyPurpose,
  LocalPep,
  PolicyMaterialConfig,
  PolicyRefresher,
  PolicySnapshotAuthority,
  PortBinding,
  publicKeyThumbprint,
  Runtime,
  RuntimeLimits,
  RuntimePolicyMaterialSource,
  SdkConfig,
  SnapshotWatermark,
  VerifiedMaterialBundle,
} from "../dist/index.js";
import { FakeHttpTransport, FakeKeyProvider, FakeReplayStore, FakeSnapshotStore, MANIFEST as BASE_MANIFEST } from "./support.mjs";

export const TRUST_DOMAIN = "trust_fs03";
export const SERVICE_ID = "docs";
export const WORKLOAD_ID = "wl_docs";
export const ISSUER_URL = "https://trust.fs03.test";
export const CONTENT_KID = "content-key-1";
export const ATTEST_KID = "attest-key-1";
export const CONTEXT_KID = "ctx-key-1";
export const WORKLOAD_KID = "workload-key-1";
export const ROOT_ID = "root_fs03";
export const ROOT_REVISION = "3";
export const TENANT_ID = "acme";
export const CALLER_ID = "portal";
export const USER_ID = "user_a";
export const MEMBERSHIP_ID = "mem_a";
export const ORG_UNIT_ID = "unit_a";
export const ORG_UNIT_ID_2 = "unit_b";
export const CLIENT_ID = "client_a";
export const MAPPING_ID = "map_a";
export const SESSION_ID = "sess_a";
export const SCOPE = { scope_type: "CALLER", tenant_id: TENANT_ID, caller_id: CALLER_ID, scope_key: `caller:${TENANT_ID}:${CALLER_ID}` };
export const GLOBAL_SCOPE = { scope_type: "GLOBAL", tenant_id: null, caller_id: null, scope_key: "global" };
export const TENANT_SCOPE = { scope_type: "TENANT", tenant_id: TENANT_ID, caller_id: null, scope_key: `tenant:${TENANT_ID}` };
export const READ_ACTION = "urn:omni:action:acme.docs:read";
export const WRITE_ACTION = "urn:omni:action:acme.docs:write";
export const FRESH_ACTION = "urn:omni:action:acme.docs:fresh";
export const APPROVE_ACTION = "urn:omni:action:acme.docs:approve";
export const REQUEST_APPROVAL_ACTION = "urn:omni:action:acme.docs:request-approval";
export const FOLDER_ACTION = "urn:omni:action:acme.docs:list-folders";
export const RESOURCE_TYPE = "urn:omni:resource:acme.docs:document";
export const FOLDER_RESOURCE_TYPE = "urn:omni:resource:acme.docs:folder";
export const OA_CAPABILITY = "urn:omni:capability:foundation:approval.grant";
export const APPROVAL_TEMPLATE_ID = "approval-template-1";
export const APPROVAL_TEMPLATE_REVISION = "1";
export const RESOURCE_FACTS_ATTRIBUTES = { document_id: "doc_1", owner_id: USER_ID, tags: ["alpha", "beta"], risk_score: 1 };
export const FOLDER_RESOURCE_FACTS_ATTRIBUTES = { folder_id: "folder_1", owner_id: USER_ID };
export const OPERATION_DIGEST = "sha256:" + "2".repeat(64);
export const PAYLOAD_DIGEST = "sha256:" + "3".repeat(64);
export const INSTANCE_DIGEST = "sha256:" + "4".repeat(64);
export const TRACEPARENT = "00-" + "1".repeat(32) + "-" + "2".repeat(16) + "-01";
export const AUDIENCE = "https://api.example.com";
export const WORKLOAD_ISSUER = "https://issuer.example.com";
export const NOW_STR = "2026-12-31T12:00:00.000Z";
export const NOW = new Date(NOW_STR);
export const BASE_NOT_BEFORE = "2026-12-31T11:00:00.000Z";
export const BASE_VALID_UNTIL = "2026-12-31T12:02:00.000Z";
export const BASE_ISSUED_AT = "2026-12-31T11:59:30.000Z";
export const BASE_RECORDED_AT = "2026-12-31T11:59:00.000Z";
export const MAX_STALE = 300_000;
export const DIGEST_ONE = "sha256:" + "1".repeat(64);
export const DIGEST_TWO = "sha256:" + "2".repeat(64);
const ROOT_USAGES = ["CONTENT", "ATTESTATION"];

const encoder = new TextEncoder();

function b64u(bytes) {
  return Buffer.from(bytes).toString("base64url");
}

function privateKeyFor(label) {
  const seed = createHash("sha256").update(label, "utf8").digest();
  const der = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]);
  return createPrivateKey({ key: der, format: "der", type: "pkcs8" });
}

function publicJwk(privateKey) {
  const jwk = createPublicKey(privateKey).export({ format: "jwk" });
  return { kty: jwk.kty, crv: jwk.crv, x: jwk.x };
}

function privateJwk(privateKey) {
  const jwk = privateKey.export({ format: "jwk" });
  return { kty: jwk.kty, crv: jwk.crv, x: jwk.x, d: jwk.d };
}

export const ROOT_PRIVATE = privateKeyFor("fs03-root-key-v1");
export const CONTENT_PRIVATE = privateKeyFor("fs03-content-key-v1");
export const ATTEST_PRIVATE = privateKeyFor("fs03-attest-key-v1");
export const WORKLOAD_PRIVATE = privateKeyFor("fs03-workload-key-v1");
export const CONTEXT_PRIVATE = privateKeyFor("fs03-context-envelope-key-v1");
export const ROOT_JWK = publicJwk(ROOT_PRIVATE);
export const CONTENT_JWK = publicJwk(CONTENT_PRIVATE);
export const ATTEST_JWK = publicJwk(ATTEST_PRIVATE);
export const WORKLOAD_JWK = publicJwk(WORKLOAD_PRIVATE);
export const CONTEXT_JWK = publicJwk(CONTEXT_PRIVATE);
export const WORKLOAD_THUMBPRINT = publicKeyThumbprint(WORKLOAD_JWK);
export const CONTEXT_THUMBPRINT = publicKeyThumbprint(CONTEXT_JWK);
export const ROOT_THUMBPRINT = publicKeyThumbprint(ROOT_JWK);

let attestationCounter = 0;

function jws(privateKey, kid, typ, domain, payload, extra = {}) {
  const header = { alg: "EdDSA", kid, typ, contract_version: "1.0" };
  if (domain !== null) header.digest_domain = domain;
  Object.assign(header, extra);
  const headerSegment = b64u(canonicalize(header));
  const payloadSegment = b64u(payload);
  const signature = cryptoSign(null, Buffer.from(`${headerSegment}.${payloadSegment}`, "ascii"), privateKey);
  return `${headerSegment}.${payloadSegment}.${b64u(signature)}`;
}

function domainDigest(domain, value) {
  const input = Buffer.concat([Buffer.from(domain, "utf8"), Buffer.from([0]), Buffer.from(canonicalize(value))]);
  return `sha256:${createHash("sha256").update(input).digest("hex")}`;
}

function canonicalSorted(values) {
  return values
    .map((item) => ({ item, key: Buffer.from(canonicalize(item)).toString("hex") }))
    .sort((left, right) => (left.key < right.key ? -1 : left.key > right.key ? 1 : 0))
    .map((entry) => entry.item);
}

export function wireTime(value) {
  return value.toISOString();
}

export function rootRecord({
  rootId = ROOT_ID,
  publicJwkValue = ROOT_JWK,
  usages = ROOT_USAGES,
  rootRevision = ROOT_REVISION,
  state = "ACTIVE",
  notBefore = BASE_NOT_BEFORE,
  validUntil = BASE_VALID_UNTIL,
} = {}) {
  const digest = trustRootDigest({ trust_domain: TRUST_DOMAIN, root_id: rootId, usages: [...usages], public_key_jwk: publicJwkValue });
  return {
    root_id: rootId, root_revision: rootRevision, root_digest: digest, usages: [...usages],
    public_key_jwk: { ...publicJwkValue }, not_before: notBefore, valid_until: validUntil, state,
  };
}

export function keyRecord(kid, publicJwkValue, usages, {
  rootId = ROOT_ID, state = "ACTIVE", notBefore = BASE_NOT_BEFORE, validUntil = BASE_VALID_UNTIL, keyRevision = "1",
} = {}) {
  return {
    kid, root_id: rootId, issuer: ISSUER_URL, usages: [...usages], public_key_jwk: { ...publicJwkValue },
    not_before: notBefore, valid_until: validUntil, state, key_revision: keyRevision,
  };
}

export function buildPin() {
  const root = rootRecord();
  return BootstrapTrustPin.fromMapping({
    trust_domain: TRUST_DOMAIN, root_id: ROOT_ID, min_root_revision: ROOT_REVISION,
    root_digest: root.root_digest, public_key_jwk: { ...ROOT_JWK }, public_key_thumbprint: ROOT_THUMBPRINT,
  });
}

export function wirePin(pin) {
  return {
    trust_domain: pin.trustDomain, root_id: pin.rootId, min_root_revision: pin.minRootRevision,
    root_digest: pin.rootDigest, public_key_jwk: { ...pin.publicKeyJwk }, public_key_thumbprint: pin.publicKeyThumbprint,
  };
}

export function buildTrustBundle({
  trustRevision = "13", issuedAt = BASE_ISSUED_AT, notBefore = BASE_NOT_BEFORE, validUntil = BASE_VALID_UNTIL,
  maxStaleMs = MAX_STALE, keys = null, roots = null, rootRotationProofs = [],
} = {}) {
  const body = {
    schema: "omni.foundation.trust-bundle.v1", contract_version: "1.0", trust_domain: TRUST_DOMAIN,
    trust_scope: "GLOBAL", tenant_id: null, trust_revision: trustRevision, issued_at: issuedAt,
    not_before: notBefore, valid_until: validUntil, max_stale_ms: maxStaleMs,
    roots: roots ?? [rootRecord()],
    root_rotation_proofs: [...rootRotationProofs],
    keys: keys ?? [keyRecord(CONTENT_KID, CONTENT_JWK, ["CONTENT"]), keyRecord(ATTEST_KID, ATTEST_JWK, ["ATTESTATION"])],
    issuer_trusts: [],
  };
  const contentDigest = domainDigest(snapshotDomains.trustBundle, body);
  return { ...body, content_digest: contentDigest, content_signatures: [jws(CONTENT_PRIVATE, CONTENT_KID, "omni-trust-bundle+jws", snapshotDomains.trustBundle, canonicalize(body))] };
}

export function buildRotationProof({
  oldRootId = ROOT_ID, oldRootRevision = ROOT_REVISION, oldRootDigest, oldPublicJwkValue = ROOT_JWK, oldPrivate = ROOT_PRIVATE,
  newRootId, newRootRevision, newRootDigest, newPublicJwkValue, newPrivate,
}) {
  const body = {
    old_root_id: oldRootId, old_root_revision: oldRootRevision, old_root_digest: oldRootDigest,
    new_root_id: newRootId, new_root_revision: newRootRevision, new_root_digest: newRootDigest,
  };
  const rotationDigest = domainDigest("omni.foundation.root-rotation-proof.v1", body);
  const payload = canonicalize({ ...body, rotation_digest: rotationDigest });
  const extra = { rotation_digest: rotationDigest };
  return {
    ...body,
    rotation_digest: rotationDigest,
    new_root_possession_proof: jws(newPrivate, newRootId, "omni-root-rotation-possession+jws", "omni.foundation.root-rotation-proof.v1", payload, extra),
    old_root_signature: jws(oldPrivate, oldRootId, "omni-root-rotation-approval+jws", "omni.foundation.root-rotation-proof.v1", payload, extra),
  };
}

function actionDescriptor(action, declaredCategory, { sideEffect, idempotencyRequired, maxStaleMs, approvalTemplateId = null, approvalTemplateRevision = null }) {
  return {
    action, resource_type: RESOURCE_TYPE, declared_category: declaredCategory, side_effect: sideEffect,
    idempotency_required: idempotencyRequired, max_stale_ms: maxStaleMs,
    approval_template_id: approvalTemplateId, approval_template_revision: approvalTemplateRevision,
    request_schema: DIGEST_ONE,
  };
}

export function defaultManifestActions() {
  return [
    actionDescriptor(READ_ACTION, "LOCAL_READ", { sideEffect: false, idempotencyRequired: false, maxStaleMs: 300_000 }),
    actionDescriptor(WRITE_ACTION, "LOCAL_WRITE", { sideEffect: true, idempotencyRequired: true, maxStaleMs: 60_000 }),
    actionDescriptor(FRESH_ACTION, "FRESH_SENSITIVE", { sideEffect: true, idempotencyRequired: true, maxStaleMs: 0 }),
    actionDescriptor(APPROVE_ACTION, "CRITICAL_APPROVAL", {
      sideEffect: true, idempotencyRequired: true, maxStaleMs: 0,
      approvalTemplateId: APPROVAL_TEMPLATE_ID, approvalTemplateRevision: APPROVAL_TEMPLATE_REVISION,
    }),
    actionDescriptor(REQUEST_APPROVAL_ACTION, "FRESH_SENSITIVE", { sideEffect: true, idempotencyRequired: true, maxStaleMs: 0 }),
  ];
}

export function defaultManifestResources() {
  return [
    {
      display_name: "Document", resource_type: RESOURCE_TYPE,
      attributes: [
        { name: "document_id", type: "STRING", required: true, sensitive: false },
        { name: "owner_id", type: "STRING", required: true, sensitive: false },
        { name: "tags", type: "STRING_SET", required: false, sensitive: false },
        { name: "risk_score", type: "NUMBER", required: false, sensitive: false },
      ],
      data_scope_features: ["document_id", "owner_id", "tags", "resource-instance-digest-v1"],
    },
  ];
}

export function buildManifest({
  manifestRevision = "7", actions = null, resources = null, microfrontends = null, hooks = null,
} = {}) {
  const manifest = structuredClone(BASE_MANIFEST);
  manifest.manifest_revision = manifestRevision;
  manifest.events = [];
  manifest.usage_meters = [];
  manifest.environment_bindings = [];
  if (hooks !== null) manifest.hooks = structuredClone(hooks);
  manifest.actions = actions === null ? defaultManifestActions() : structuredClone(actions);
  manifest.resources = resources === null ? defaultManifestResources() : structuredClone(resources);
  if (microfrontends !== null) manifest.microfrontends = structuredClone(microfrontends);
  const body = { ...manifest };
  delete body.manifest_digest;
  delete body.signatures;
  const digest = manifestDigest(body);
  manifest.manifest_digest = digest;
  manifest.signatures = [jws(CONTENT_PRIVATE, CONTENT_KID, "omni-manifest+jws", "omni.foundation.manifest.v1", Buffer.from(digest, "ascii"))];
  return manifest;
}

export function buildWorkloadDescriptor(manifestDigestValue, { registrationRevision = "4", workloadId = WORKLOAD_ID } = {}) {
  const preimage = {
    schema: "omni.foundation.workload-registration-descriptor.v1", contract_version: "1.0",
    workload_id: workloadId, registration_revision: registrationRevision,
    manifest_digest: manifestDigestValue, workload_key_thumbprint: WORKLOAD_THUMBPRINT,
  };
  const digest = descriptorDigest(preimage);
  const body = { ...preimage, descriptor_digest: digest };
  return {
    ...body,
    signatures: [jws(WORKLOAD_PRIVATE, WORKLOAD_KID, "omni-workload-registration-descriptor+jws", "omni.foundation.workload-registration.v1", canonicalize(body))],
  };
}

export function buildIdentitySnapshot({
  identityRevision = "12", identityEpoch = "3", issuedAt = BASE_ISSUED_AT, notBefore = BASE_NOT_BEFORE,
  validUntil = BASE_VALID_UNTIL, maxStaleMs = MAX_STALE, clients = null, callers = null, users = null,
  memberships = null, orgUnits = null, sessions = null, delegations = [], scope = SCOPE,
} = {}) {
  const window = { not_before: notBefore, valid_until: validUntil };
  const record = (identifier, key, extra = {}) => ({ [key]: identifier, state: "ACTIVE", revision: "1", ...window, ...extra });
  const body = {
    schema: "omni.foundation.identity-snapshot.v1", contract_version: "1.0", scope: structuredClone(scope),
    identity_revision: identityRevision, identity_epoch: identityEpoch, issued_at: issuedAt,
    not_before: notBefore, valid_until: validUntil, max_stale_ms: maxStaleMs,
    clients: clients ?? [record(MAPPING_ID, "mapping_id", { client_id: CLIENT_ID, caller_id: CALLER_ID })],
    callers: callers ?? [record(CALLER_ID, "caller_id")],
    users: users ?? [record(USER_ID, "user_id")],
    memberships: memberships ?? [record(MEMBERSHIP_ID, "membership_id", { user_id: USER_ID, org_unit_ids: [ORG_UNIT_ID] })],
    org_units: orgUnits ?? [
      record(ORG_UNIT_ID, "org_unit_id", { tenant_id: TENANT_ID }),
      record(ORG_UNIT_ID_2, "org_unit_id", { tenant_id: TENANT_ID }),
    ],
    sessions: sessions ?? [record(SESSION_ID, "session_id", { session_epoch: "1", user_id: USER_ID, caller_id: CALLER_ID })],
    delegations: structuredClone(delegations),
  };
  const digest = domainDigest(snapshotDomains.identitySnapshot, body);
  return {
    ...body, content_digest: digest,
    content_signatures: [jws(CONTENT_PRIVATE, CONTENT_KID, "omni-identity-snapshot+jws", snapshotDomains.identitySnapshot, canonicalize(body))],
  };
}

export function attr(source, name) { return { kind: "ATTR", source, name }; }
export function lit(type, value) { return { kind: "LITERAL", type, value }; }
export function expr(operator, ...args) {
  let items = args.map((item) => structuredClone(item));
  if (operator === "AND" || operator === "OR") items = canonicalSorted(items);
  return { op: operator, args: items };
}

function sourceFeatureSet(expression, features = new Set()) {
  if (expression === null || typeof expression !== "object") return features;
  if (expression.kind === "ATTR") {
    if (expression.source === "RESOURCE_ATTRIBUTE") features.add("resource-attributes-v1");
    if (expression.source === "RESOURCE_INSTANCE") features.add("resource-instance-digest-v1");
    return features;
  }
  for (const operand of expression.args ?? []) sourceFeatureSet(operand, features);
  return features;
}

export function buildDataScope(expression, { scopeId = "ds_1", policyRevision = "1", attributeSchemaDigest = DIGEST_TWO } = {}) {
  const body = {
    scope_id: scopeId, resource_type: RESOURCE_TYPE, expression: structuredClone(expression),
    required_features: canonicalSorted([...sourceFeatureSet(expression)]),
    attribute_schema_digest: attributeSchemaDigest, policy_revision: policyRevision,
  };
  body.scope_digest = domainDigest("omni.foundation.data-scope.v1", body);
  return body;
}

export function buildRule(ruleId, {
  effect = "ALLOW", actions, resourceTypes = [RESOURCE_TYPE], principalSelector = null,
  conditions = null, dataScope = null, fieldProjection = null, moduleIds = [],
  notBefore = null, expiresAt = null, sourceScope = SCOPE, ruleRevision = "1", ruleOrigin = "DIRECT",
} = {}) {
  const rule = {
    rule_id: ruleId, rule_revision: ruleRevision, rule_origin: ruleOrigin, effect,
    principal_selector: principalSelector ? structuredClone(principalSelector) : null,
    actions: [...actions], resource_types: [...resourceTypes],
    conditions: conditions ? structuredClone(conditions) : null,
    data_scope: dataScope ? structuredClone(dataScope) : null,
    field_projection: fieldProjection ? structuredClone(fieldProjection) : null,
    module_ids: [...moduleIds],
    approval_template_id: null, approval_template_revision: null,
    source_role_binding_id: null, source_role_binding_revision: null, source_role_definition_revision: null,
    source_permission_id: null, source_scope: structuredClone(sourceScope), source_revision: "1",
    source_digest: domainDigest("omni.foundation.policy-source.v1", { rule_id: ruleId }),
    not_before: notBefore, expires_at: expiresAt, required_features: [],
  };
  const features = new Set([...sourceFeatureSet(rule.conditions), ...(rule.data_scope ? rule.data_scope.required_features : [])]);
  if (rule.data_scope !== null) sourceFeatureSet(rule.data_scope.expression, features);
  if (effect === "APPROVAL_REQUIRED") features.add("approval-grant-v1");
  rule.required_features = canonicalSorted([...features]);
  return rule;
}

export function buildEffectiveDescriptor(action, {
  declaredCategory, effectiveCategory = null, effectiveMaxStaleMs, manifestDigestValue,
  effectiveRevision = "1", approvalTemplateId = null, approvalTemplateRevision = null,
  oaCapability = null, approvalRequestAction = null, approvalRequestFieldProjection = null,
  resourceType = RESOURCE_TYPE,
} = {}) {
  const body = {
    schema: "omni.foundation.effective-action-descriptor.v1", contract_version: "1.0",
    action, resource_type: resourceType, declared_category: declaredCategory,
    effective_category: effectiveCategory ?? declaredCategory, effective_max_stale_ms: effectiveMaxStaleMs,
    approval_template_id: approvalTemplateId, approval_template_revision: approvalTemplateRevision,
    oa_capability: oaCapability, approval_request_action: approvalRequestAction,
    approval_request_field_projection: approvalRequestFieldProjection === null
      ? null
      : { fields: canonicalSorted(approvalRequestFieldProjection.fields) },
    manifest_digest: manifestDigestValue, effective_revision: effectiveRevision,
    action_descriptor_digest: "sha256:" + "0".repeat(64),
  };
  body.action_descriptor_digest = effectiveActionDigest(body);
  return body;
}

export function defaultDescriptors(manifestDigestValue) {
  return [
    buildEffectiveDescriptor(READ_ACTION, { declaredCategory: "LOCAL_READ", effectiveMaxStaleMs: 300_000, manifestDigestValue }),
    buildEffectiveDescriptor(WRITE_ACTION, { declaredCategory: "LOCAL_WRITE", effectiveMaxStaleMs: 60_000, manifestDigestValue }),
    buildEffectiveDescriptor(FRESH_ACTION, { declaredCategory: "FRESH_SENSITIVE", effectiveMaxStaleMs: 0, manifestDigestValue }),
    buildEffectiveDescriptor(APPROVE_ACTION, {
      declaredCategory: "CRITICAL_APPROVAL", effectiveMaxStaleMs: 0, manifestDigestValue,
      approvalTemplateId: APPROVAL_TEMPLATE_ID, approvalTemplateRevision: APPROVAL_TEMPLATE_REVISION,
      oaCapability: OA_CAPABILITY, approvalRequestAction: REQUEST_APPROVAL_ACTION,
      approvalRequestFieldProjection: { fields: ["document_id", "owner_id"] },
    }),
    buildEffectiveDescriptor(REQUEST_APPROVAL_ACTION, { declaredCategory: "FRESH_SENSITIVE", effectiveMaxStaleMs: 0, manifestDigestValue }),
  ];
}

export function defaultPrincipalDigest() {
  return principalContextDigest(defaultPrincipal());
}

export function defaultPrincipal(actorKind = "END_USER") {
  return {
    schema: "omni.foundation.principal-context.v1", contract_version: "1.0",
    tenant_id: TENANT_ID, caller_id: CALLER_ID, actor_kind: actorKind,
    client: { client_id: CLIENT_ID, mapping_id: MAPPING_ID },
    end_user: actorKind === "CALLER_ONLY" ? null : { user_id: USER_ID, membership_id: MEMBERSHIP_ID, org_unit_ids: [ORG_UNIT_ID] },
    extensions: {},
  };
}

export function defaultRules() {
  return [
    buildRule("rule_read", { effect: "ALLOW", actions: [READ_ACTION] }),
    buildRule("rule_write", { effect: "ALLOW", actions: [WRITE_ACTION], principalSelector: { kind: "ORG_UNIT_ID", value: ORG_UNIT_ID } }),
    buildRule("rule_fresh", { effect: "ALLOW", actions: [FRESH_ACTION], principalSelector: { kind: "USER_ID", value: USER_ID } }),
    buildRule("rule_approve", { effect: "ALLOW", actions: [APPROVE_ACTION], principalSelector: { kind: "MEMBERSHIP_ID", value: MEMBERSHIP_ID } }),
    buildRule("rule_request_approval", { effect: "ALLOW", actions: [REQUEST_APPROVAL_ACTION], principalSelector: { kind: "PRINCIPAL_DIGEST", value: defaultPrincipalDigest() } }),
  ];
}

export function defaultDependencies(scope = SCOPE) {
  const choices = { GLOBAL: GLOBAL_SCOPE, TENANT: TENANT_SCOPE, CALLER: SCOPE };
  const order = scope.scope_type === "GLOBAL" ? ["GLOBAL"] : scope.scope_type === "TENANT" ? ["GLOBAL", "TENANT"] : ["GLOBAL", "TENANT", "CALLER"];
  return order.map((layer) => {
    const base = `fs03-dep-${layer.toLowerCase()}-v1`;
    return {
      scope: structuredClone(choices[layer]), revision: layer === "CALLER" ? "7" : "1",
      digest: "sha256:" + createHash("sha256").update(base + "-digest").digest("hex"),
      rbac_input_digest: "sha256:" + createHash("sha256").update(base + "-rbac").digest("hex"),
    };
  });
}

export function buildPolicyBundle({
  manifestDigestValue, rules = null, descriptors = null, policyRevision = "1", notBefore = BASE_NOT_BEFORE,
  validUntil = BASE_VALID_UNTIL, maxStaleMs = MAX_STALE, scope = SCOPE, dependencies = null,
  rbacCompilerOwner = "rbac_fs03", rbacCompilerRevision = "2", rbacCompilerVersion = "rbac-to-policy.v1",
  rbacInputDigest = "sha256:" + "a".repeat(64),
}) {
  const normalizedRules = canonicalSorted((rules ?? defaultRules()).map((rule) => structuredClone(rule)));
  const normalizedDescriptors = canonicalSorted((descriptors ?? defaultDescriptors(manifestDigestValue)).map((item) => structuredClone(item)));
  const deps = dependencies ?? defaultDependencies(scope);
  const dependencyKeys = new Set(deps.map((dependency) => dependency.scope.scope_key));
  for (const rule of normalizedRules) {
    if (!dependencyKeys.has(rule.source_scope.scope_key)) {
      throw new ContractError("integrity_error", "rule source scope is not a bundle dependency");
    }
  }
  const compiler = { rbac_compiler_owner: rbacCompilerOwner, rbac_compiler_version: rbacCompilerVersion, rbac_compiler_revision: rbacCompilerRevision };
  const compositionDigest = domainDigest("omni.foundation.policy-composition.v1", {
    policy_dependencies: structuredClone(deps), ...compiler, scope: structuredClone(scope),
  });
  const mapped = new Map();
  for (const descriptor of normalizedDescriptors) mapped.set(descriptor.action, descriptor.manifest_digest);
  const referenced = new Set();
  for (const rule of normalizedRules) for (const action of rule.actions) referenced.add(action);
  const manifestEntries = [...new Set([...mapped.keys(), ...referenced])]
    .map((action) => ({ manifest_digest: mapped.get(action), action }))
    .sort((left, right) => (left.manifest_digest < right.manifest_digest ? -1 : left.manifest_digest > right.manifest_digest ? 1 : left.action < right.action ? -1 : left.action > right.action ? 1 : 0));
  const manifestSetDigest = domainDigest("omni.foundation.manifest-set.v1", manifestEntries);
  const featureSet = new Set();
  for (const rule of normalizedRules) for (const feature of rule.required_features) featureSet.add(feature);
  if (normalizedDescriptors.some((descriptor) => descriptor.effective_category === "CRITICAL_APPROVAL")) featureSet.add("approval-grant-v1");
  const body = {
    schema: "omni.foundation.policy-bundle.v1", contract_version: "1.0", bundle_id: "bundle-fs03",
    scope: structuredClone(scope), policy_revision: policyRevision, created_at: BASE_ISSUED_AT,
    not_before: notBefore, valid_until: validUntil, max_stale_ms: maxStaleMs, default_effect: "DENY",
    rbac_compiler_owner: rbacCompilerOwner, rbac_compiler_version: rbacCompilerVersion,
    rbac_compiler_revision: rbacCompilerRevision, rbac_input_digest: rbacInputDigest,
    policy_dependencies: structuredClone(deps), composition_digest: compositionDigest,
    rules: normalizedRules, effective_actions: normalizedDescriptors,
    required_features: canonicalSorted([...featureSet]), manifest_set_digest: manifestSetDigest,
  };
  const contentDigest = domainDigest("omni.foundation.policy-bundle.v1", body);
  return {
    ...body, content_digest: contentDigest,
    content_signatures: [jws(CONTENT_PRIVATE, CONTENT_KID, "omni-policy-bundle+jws", "omni.foundation.policy-bundle.v1", canonicalize(body))],
  };
}

export function buildRegistrationSnapshot({
  manifest, manifestDigestValue, workloadDescriptor, scope = SCOPE, registrationRevision = "9",
  notBefore = BASE_NOT_BEFORE, validUntil = BASE_VALID_UNTIL, viewState = "ACTIVE", viewRevision = "1",
}) {
  const entries = [
    {
      subject_type: "MANIFEST", subject_id: "manifest-" + manifestDigestValue.slice(7), subject_digest: manifestDigestValue,
      state: "ACTIVE", revision: String(manifest.manifest_revision), not_before: notBefore, valid_until: validUntil,
      descriptor: structuredClone(manifest),
    },
    {
      subject_type: "WORKLOAD", subject_id: WORKLOAD_ID, subject_digest: workloadDescriptor.descriptor_digest,
      state: "ACTIVE", revision: String(workloadDescriptor.registration_revision), not_before: notBefore, valid_until: validUntil,
      descriptor: structuredClone(workloadDescriptor),
    },
  ];
  const viewsByDigest = new Map();
  for (const item of manifest.microfrontends ?? []) viewsByDigest.set(item.artifact_digest, item);
  for (const digest of [...viewsByDigest.keys()].sort()) {
    entries.push({
      subject_type: "MICROFRONTEND", subject_id: "view-" + digest.slice(7), subject_digest: digest,
      state: viewState, revision: viewState === "ACTIVE" ? viewRevision : "2",
      not_before: notBefore, valid_until: validUntil, descriptor: structuredClone(viewsByDigest.get(digest)),
    });
  }
  const subjects = entries.map((entry) => ({ subject_type: entry.subject_type, subject_id: entry.subject_id, subject_digest: entry.subject_digest }));
  const coverage = {
    requesting_workload_id: WORKLOAD_ID,
    required_subjects_digest: registrationCoverageDigest(subjects).digest,
    policy_manifest_count: 1, workload_count: 1, portal_view_count: viewsByDigest.size,
  };
  const body = {
    schema: "omni.foundation.registration-snapshot.v1", contract_version: "1.0", scope: structuredClone(scope),
    registration_revision: registrationRevision, coverage, entries,
  };
  const snapshotDigest = domainDigest(snapshotDomains.registrationSnapshot, body);
  return {
    ...body, snapshot_digest: snapshotDigest,
    signatures: [jws(ATTEST_PRIVATE, ATTEST_KID, "omni-registration-snapshot+jws", snapshotDomains.registrationSnapshot, canonicalize(body))],
  };
}

export function buildRevocationEntry(index, {
  scope = SCOPE, subjectType = "SESSION", subjectId = null, subjectEpoch = "1",
  recordedAt = BASE_RECORDED_AT, reasonCode = "SESSION_LOGOUT",
} = {}) {
  const scopeKey = scope.scope_key;
  const cursor = `rev:${scopeKey}:${index}`;
  const body = {
    schema: "omni.foundation.revocation.v1", contract_version: "1.0", revocation_id: `rev-session-${index}`,
    scope: structuredClone(scope), subject_type: subjectType, subject_id: subjectId ?? `sess_old_${index}`,
    subject_digest: null, subject_revision: null,
    subject_epoch: ["SESSION", "DELEGATION"].includes(subjectType) ? subjectEpoch : null,
    reason_code: reasonCode, effective_at: recordedAt, recorded_at: recordedAt,
    cursor, previous_cursor: index === 1 ? null : `rev:${scopeKey}:${index - 1}`,
  };
  return {
    ...body, revocation_digest: domainDigest(snapshotDomains.revocation, body),
    signatures: [jws(CONTENT_PRIVATE, CONTENT_KID, "omni-revocation+jws", snapshotDomains.revocation, canonicalize(body))],
  };
}

export function buildRevocationPage({ scope = SCOPE, entries = null, fromCursor = null, nextCursor = null, gap = false } = {}) {
  const scopeKey = scope.scope_key;
  const list = entries === null ? [buildRevocationEntry(1, { scope })] : entries.map((item) => structuredClone(item));
  const from = fromCursor ?? (list.length > 0 ? list[0].cursor : `rev:${scopeKey}:1`);
  const next = nextCursor ?? (list.length > 0 ? list[list.length - 1].cursor : from);
  const body = {
    schema: "omni.foundation.revocation-page.v1", contract_version: "1.0", scope: structuredClone(scope),
    from_cursor: from, next_cursor: next, entries: list, gap,
  };
  return {
    ...body, page_digest: domainDigest(snapshotDomains.revocationPage, body),
    signatures: [jws(CONTENT_PRIVATE, CONTENT_KID, "omni-revocation-page+jws", snapshotDomains.revocationPage, canonicalize(body))],
  };
}

export function buildSnapshotContent({ bundle, trustBundle, identitySnapshot, registrationSnapshot, revocationPage }) {
  return {
    policy_bundle: structuredClone(bundle), trust_bundle: structuredClone(trustBundle),
    identity_snapshot: structuredClone(identitySnapshot), registration_snapshot: structuredClone(registrationSnapshot),
    revocation_page: structuredClone(revocationPage),
  };
}

export function buildSnapshotHead({
  content, snapshotId, identityRevision, identityEpoch, policyRevision, policyHeadRevision,
  trustRevision, registrationRevision, scope = SCOPE,
}) {
  const bundle = content.policy_bundle;
  const registration = content.registration_snapshot;
  const page = content.revocation_page;
  const contentDigest = snapshotContentDigest(content).digest;
  const body = {
    schema: "omni.foundation.snapshot-head.v1", contract_version: "1.0", scope: structuredClone(scope),
    snapshot_id: snapshotId, identity_revision: identityRevision, identity_epoch: identityEpoch,
    policy_revision: policyRevision, policy_head_revision: policyHeadRevision,
    policy_dependencies: structuredClone(bundle.policy_dependencies),
    policy_composition_digest: bundle.composition_digest, trust_revision: trustRevision,
    registration_revision: registrationRevision, registration_snapshot_digest: registration.snapshot_digest,
    revocation_cursor: page.next_cursor, manifest_set_digest: bundle.manifest_set_digest, snapshot_digest: contentDigest,
  };
  return {
    ...body, head_digest: domainDigest(snapshotDomains.snapshotHead, body),
    head_signatures: [jws(ATTEST_PRIVATE, ATTEST_KID, "omni-snapshot-head+jws", snapshotDomains.snapshotHead, canonicalize(body))],
  };
}

export function buildAttestationRequest({
  snapshotId, workloadId = WORKLOAD_ID, requestId = "req-att-1", nonce = "A".repeat(24), knownContentDigest = null,
}) {
  return {
    schema: "omni.foundation.attestation-request.v1", contract_version: "1.0", snapshot_id: snapshotId,
    workload_id: workloadId, request_id: requestId, nonce, known_content_digest: knownContentDigest,
  };
}

export function buildAttestation({
  request, content, head, attestationId, issuedAt, validUntil, maxStaleMs = MAX_STALE, notBefore = null,
}) {
  const body = {
    schema: "omni.foundation.policy-attestation.v1", contract_version: "1.0", attestation_id: attestationId,
    snapshot_id: request.snapshot_id, scope: structuredClone(head.scope), issued_at: issuedAt,
    not_before: notBefore ?? issuedAt, valid_until: validUntil, max_stale_ms: maxStaleMs,
    content_digest: snapshotContentDigest(content).digest, component_digests: componentDigests(content),
    head: structuredClone(head), request_id: request.request_id, workload_id: request.workload_id,
    nonce: request.nonce, request_digest: domainDigest(snapshotDomains.attestationRequest, request),
  };
  return {
    ...body, attestation_digest: domainDigest(snapshotDomains.policyAttestation, body),
    signatures: [jws(ATTEST_PRIVATE, ATTEST_KID, "omni-policy-attestation+jws", snapshotDomains.policyAttestation, canonicalize(body), { attestation_id: attestationId })],
  };
}

export function buildBootstrapResponse({ wireRequest, content, head, trustBundle, policyAttestation, issuedAt = BASE_ISSUED_AT, validUntil = BASE_VALID_UNTIL, sdkMinVersion = "0.1.0" }) {
  const body = {
    schema: "omni.foundation.bootstrap-response.v1", contract_version: "1.0",
    request_id: wireRequest.request_id, request_digest: domainDigest(snapshotDomains.bootstrapRequest, wireRequest),
    nonce: wireRequest.nonce, workload_id: wireRequest.workload_id,
    trust_bundle: structuredClone(trustBundle), snapshot_head: structuredClone(head),
    snapshot_content: structuredClone(content), policy_attestation: structuredClone(policyAttestation),
    sdk_min_version: sdkMinVersion, issued_at: issuedAt, valid_until: validUntil,
  };
  const responseDigest = domainDigest("omni.foundation.bootstrap-response.v1", body);
  return {
    ...body, response_digest: responseDigest,
    signatures: [jws(CONTENT_PRIVATE, CONTENT_KID, "omni-bootstrap-response+jws", null, Buffer.from(responseDigest, "ascii"), { response_digest: responseDigest })],
  };
}

export function resignBootstrapResponse(response, { privateKey = CONTENT_PRIVATE, kid = CONTENT_KID } = {}) {
  const body = { ...response };
  delete body.response_digest;
  delete body.signatures;
  const responseDigest = domainDigest("omni.foundation.bootstrap-response.v1", body);
  return {
    ...body, response_digest: responseDigest,
    signatures: [jws(privateKey, kid, "omni-bootstrap-response+jws", null, Buffer.from(responseDigest, "ascii"), { response_digest: responseDigest })],
  };
}

export function resignRegistrationSnapshot(snapshot) {
  const body = { ...snapshot };
  delete body.snapshot_digest;
  delete body.signatures;
  const snapshotDigest = domainDigest(snapshotDomains.registrationSnapshot, body);
  return {
    ...body, snapshot_digest: snapshotDigest,
    signatures: [jws(ATTEST_PRIVATE, ATTEST_KID, "omni-registration-snapshot+jws", snapshotDomains.registrationSnapshot, canonicalize(body))],
  };
}

export function buildFixture({
  clock = null, manifest = null, rules = null, descriptors = null, identityKwargs = null,
  registrationKwargs = null, revocationEntries = null, revocationGap = false, policyRevision = "1",
  policyHeadRevision = "7", identityRevision = "12", identityEpoch = "3", trustRevision = "13",
  registrationRevision = "9", snapshotId = "snap-1", notBefore = BASE_NOT_BEFORE,
  validUntil = BASE_VALID_UNTIL, issuedAt = BASE_ISSUED_AT, maxStaleMs = MAX_STALE,
  trustBundle = null, bundleKwargs = null, bootstrapAttestationId = "att-boot-1",
  bootstrapAttestationIssuedAt = BASE_ISSUED_AT, identitySnapshot = null,
  registrationSnapshot = null, revocationPage = null,
} = {}) {
  if (clock === null) {
    clock = { wall: new Date(NOW.getTime()), mono: 10_000_000_000n, wallTime() { return new Date(this.wall.getTime()); }, monotonic() { return this.mono; }, advance(ms) { this.wall = new Date(this.wall.getTime() + ms); this.mono += BigInt(ms) * 1_000_000n; }, wallBack(ms) { this.wall = new Date(this.wall.getTime() - ms); }, monotonicBack(ms) { this.mono -= BigInt(ms) * 1_000_000n; } };
  }
  const manifestDict = manifest === null ? buildManifest() : structuredClone(manifest);
  const md = manifestDigest(manifestDict);
  if (manifestDict.manifest_digest !== md) throw new Error("fixture manifest_digest is not normalized");
  const workloadDescriptor = buildWorkloadDescriptor(md);
  const trust = trustBundle === null
    ? buildTrustBundle({ trustRevision, issuedAt, notBefore, validUntil, maxStaleMs })
    : structuredClone(trustBundle);
  const identity = identitySnapshot === null
    ? buildIdentitySnapshot({ identityRevision, identityEpoch, issuedAt, notBefore, validUntil, maxStaleMs, ...(identityKwargs ?? {}) })
    : structuredClone(identitySnapshot);
  const bundle = buildPolicyBundle({
    manifestDigestValue: md, rules, descriptors, policyRevision, notBefore, validUntil, maxStaleMs, ...(bundleKwargs ?? {}),
  });
  const registration = registrationSnapshot === null
    ? buildRegistrationSnapshot({
      manifest: manifestDict, manifestDigestValue: md, workloadDescriptor,
      registrationRevision, notBefore, validUntil, ...(registrationKwargs ?? {}),
    })
    : structuredClone(registrationSnapshot);
  const page = revocationPage === null
    ? buildRevocationPage({ entries: revocationEntries === null ? null : [...revocationEntries], gap: revocationGap })
    : structuredClone(revocationPage);
  const content = buildSnapshotContent({ bundle, trustBundle: trust, identitySnapshot: identity, registrationSnapshot: registration, revocationPage: page });
  const head = buildSnapshotHead({
    content, snapshotId, identityRevision: identity.identity_revision, identityEpoch: identity.identity_epoch,
    policyRevision, policyHeadRevision, trustRevision: trust.trust_revision, registrationRevision: registration.registration_revision,
  });
  const fixture = {
    clock, manifest: manifestDict, manifestDigest: md, workloadDescriptor, trustBundle: trust,
    identitySnapshot: identity, bundle, registrationSnapshot: registration, revocationPage: page,
    content, head, pin: buildPin(), snapshotId, policyRevision, policyHeadRevision, identityRevision,
    identityEpoch, trustRevision, registrationRevision, issuedAt, validUntil, notBefore, maxStaleMs,
    bootstrapAttestationId, bootstrapAttestationIssuedAt,
    currentAttestationRequest({ workloadId = WORKLOAD_ID, requestId = "req-att-1", nonce = "A".repeat(24) } = {}) {
      return buildAttestationRequest({ snapshotId: this.head.snapshot_id, workloadId, requestId, nonce, knownContentDigest: this.head.snapshot_digest });
    },
    buildAttestationFor(request, { attestationId, issuedAt, validUntil: attValidUntil = null, maxStaleMs: attMaxStale = null, notBefore: attNotBefore = null, head: attHead = null, content: attContent = null }) {
      return buildAttestation({
        request, content: attContent ?? this.content, head: attHead ?? this.head, attestationId,
        issuedAt, validUntil: attValidUntil ?? this.validUntil, maxStaleMs: attMaxStale ?? this.maxStaleMs, notBefore: attNotBefore,
      });
    },
    bootstrapAttestation(wireRequest) {
      const pseudo = buildAttestationRequest({
        snapshotId: this.head.snapshot_id, workloadId: wireRequest.workload_id,
        requestId: wireRequest.request_id, nonce: wireRequest.nonce,
        knownContentDigest: this.head.snapshot_digest,
      });
      return this.buildAttestationFor(pseudo, { attestationId: this.bootstrapAttestationId, issuedAt: this.bootstrapAttestationIssuedAt });
    },
    buildBootstrapResponseFor(wireRequest) {
      return buildBootstrapResponse({
        wireRequest, content: this.content, head: this.head, trustBundle: this.trustBundle,
        policyAttestation: this.bootstrapAttestation(wireRequest), issuedAt: this.issuedAt, validUntil: this.validUntil,
      });
    },
  };
  return fixture;
}

export class FakePolicySnapshotSource {
  constructor(fixture, clock) {
    this.fixture = fixture;
    this.clock = clock;
    this.productionBacked = false;
    this.calls = [];
    this.bootstrapRequests = [];
    this.attestRequests = [];
    this.headRequests = [];
    this.snapshotRequests = [];
    this.bootstrapOutcomes = [];
    this.headOutcomes = [];
    this.snapshotOutcomes = [];
    this.attestOutcomes = [];
    this._lastIssuedAt = null;
  }

  async _resolve(outcomes, fallback) {
    if (outcomes.length === 0) return fallback();
    const value = outcomes.shift();
    if (value instanceof Error) throw value;
    if (typeof value === "function") return value();
    return value;
  }

  _nextAttestation(request) {
    attestationCounter += 1;
    const now = this.clock.wallTime();
    const baseline = new Date(now.getTime() - 30_000);
    let issued = baseline;
    if (this._lastIssuedAt !== null) {
      const candidate = new Date(this._lastIssuedAt.getTime() + 1);
      if (candidate.getTime() > baseline.getTime()) issued = candidate;
    }
    this._lastIssuedAt = issued;
    return this.fixture.buildAttestationFor(request, {
      attestationId: `att-${attestationCounter}`,
      issuedAt: wireTime(issued),
      validUntil: this.fixture.validUntil,
      maxStaleMs: this.fixture.maxStaleMs,
    });
  }

  async bootstrap(request) {
    this.calls.push(["bootstrap", structuredClone(request)]);
    this.bootstrapRequests.push(structuredClone(request));
    return this._resolve(this.bootstrapOutcomes, () => this.fixture.buildBootstrapResponseFor(request));
  }

  async head(scope) {
    this.calls.push(["head", structuredClone(scope)]);
    this.headRequests.push(structuredClone(scope));
    return this._resolve(this.headOutcomes, () => structuredClone(this.fixture.head));
  }

  async snapshot(snapshotId) {
    this.calls.push(["snapshot", snapshotId]);
    this.snapshotRequests.push(snapshotId);
    return this._resolve(this.snapshotOutcomes, () => structuredClone(this.fixture.content));
  }

  async attest(request) {
    this.calls.push(["attest", structuredClone(request)]);
    this.attestRequests.push(structuredClone(request));
    return this._resolve(this.attestOutcomes, () => this._nextAttestation(request));
  }

  async revocations(cursor, limit) {
    this.calls.push(["revocations", [cursor, limit]]);
    return buildRevocationPage();
  }

  switchFixture(fixture) {
    this.fixture = fixture;
    this.clock = fixture.clock;
  }
}

const activeHarnesses = new Set();

export async function closeAllHarnesses() {
  for (const harness of [...activeHarnesses]) {
    activeHarnesses.delete(harness);
    try {
      await harness.refresher.close(0);
    } catch {
      /* best-effort test cleanup */
    }
  }
}

export function buildRuntimeHarness(fixture, { store = null, source = null, production = false } = {}) {
  const clock = fixture.clock;
  const binding = new PortBinding(TRUST_DOMAIN, SERVICE_ID, WORKLOAD_ID);
  const fixtureSource = source ?? new FakePolicySnapshotSource(fixture, clock);
  const snapshotStore = store ?? new FakeSnapshotStore(binding, { productionBacked: production, persistent: production, atomicCompareAndSave: production });
  const materialConfig = new PolicyMaterialConfig({
    serviceId: SERVICE_ID, workloadId: WORKLOAD_ID, trustDomain: TRUST_DOMAIN, snapshotScope: SCOPE,
    source: fixtureSource, snapshotStore, clock,
  });
  const authority = new PolicySnapshotAuthority(materialConfig);
  const init = {
    serviceId: SERVICE_ID, workloadId: WORKLOAD_ID,
    manifestBytes: new Uint8Array(canonicalize(fixture.manifest)),
    manifestSourceVersion: fixture.manifest.manifest_revision,
    coreEndpoints: [
      new CoreEndpoint(EndpointPurpose.BOOTSTRAP, "https://core.fs03.test/bootstrap"),
      new CoreEndpoint(EndpointPurpose.ATTESTATION, "https://core.fs03.test/attest"),
      new CoreEndpoint(EndpointPurpose.SNAPSHOT, "https://core.fs03.test/snapshot"),
    ],
    requiredCapabilities: new Set(fixture.manifest.required_capabilities),
    requiredKeyPurposes: new Set([KeyPurpose.CONTEXT_ENVELOPE]),
    trustDomain: TRUST_DOMAIN, rootPin: fixture.pin, minTrustRevision: 1, trustEpoch: 4,
    clock,
    keyProvider: new FakeKeyProvider(binding, new Set([KeyPurpose.CONTEXT_ENVELOPE]), production),
    snapshotStore,
    replayStore: new FakeReplayStore(binding, { productionBacked: production, persistentCrossInstance: production, atomic: production }),
    httpTransport: new FakeHttpTransport(binding, new Set(Object.values(EndpointPurpose)), production),
    bootstrapAuthority: authority,
    httpLimits: new HttpLimits(50, 100, 100, 100, 300, 1_000_000, 1_000_000),
    limits: new RuntimeLimits({
      bootstrapTimeoutMs: 1_000, refreshTimeoutMs: 1_000, refreshIntervalMs: 60_000,
      maxBootstrapAttempts: 1, retryBackoffMs: 1, maxManifestBytes: 1_000_000, maxInFlight: 2, maxWaiters: 4,
    }),
  };
  const config = production ? new SdkConfig(init) : SdkConfig.forTestsOnly(init);
  const runtime = new Runtime(config);
  const materialSource = new RuntimePolicyMaterialSource(runtime);
  const refresher = new PolicyRefresher(runtime, materialSource);
  const harness = { fixture, runtime, source: fixtureSource, authority, materialConfig, store: snapshotStore, clock, materialSource, refresher, binding };
  activeHarnesses.add(harness);
  return harness;
}

// --------------------------------------------------------------------------- //
// VerifiedContext / ActionInvocation builders
// --------------------------------------------------------------------------- //
export function buildActorContext(fixture, {
  actorKind = "END_USER", principalOverrides = null, session = true, assertionReference = true,
} = {}) {
  const principal = defaultPrincipal(actorKind);
  if (principalOverrides) {
    for (const [key, value] of Object.entries(principalOverrides)) {
      if (key === "end_user" && value && principal.end_user !== null) Object.assign(principal.end_user, value);
      else if (key === "client" && value) Object.assign(principal.client, value);
      else principal[key] = value;
    }
  }
  const principalDigest = principalContextDigest(principal);
  const sessionValue = actorKind === "CALLER_ONLY" ? (session === true ? null : session)
    : (session === true ? { session_id: SESSION_ID, session_epoch: "1", session_revision: "1", state: "ACTIVE" } : session);
  const referenceValue = actorKind === "CALLER_ONLY" ? (assertionReference === true ? null : assertionReference)
    : (assertionReference === true ? { actor_issuer: WORKLOAD_ISSUER, actor_issuer_key_thumbprint: CONTEXT_THUMBPRINT, assertion_digest: "sha256:" + "9".repeat(64) } : assertionReference);
  const execution = {
    schema: "omni.foundation.execution-context.v1", contract_version: "1.0", principal_digest: principalDigest,
    session: sessionValue, delegation: null, assertion_reference: referenceValue,
    identity_revision: fixture.identityRevision, identity_epoch: fixture.identityEpoch, extensions: {},
  };
  return {
    schema: "omni.foundation.actor-context.v1", contract_version: "1.0", principal, execution,
    principal_digest: principalDigest, execution_context_digest: executionContextDigest(execution),
  };
}

export function buildAuthorizationScope(fixture, {
  action, resourceFacts, resourceDescriptor, fieldProjection = null, dataScope = null,
  notAfter = BASE_VALID_UNTIL, operationDigest = OPERATION_DIGEST, requestPayloadDigest = PAYLOAD_DIGEST,
} = {}) {
  const descriptor = fixture.bundle.effective_actions.find((item) => item.action === action);
  if (descriptor === undefined) throw new Error(`missing descriptor for ${action}`);
  const facts = validateResourceFacts(resourceFacts, { resourceDescriptor });
  const scope = {
    schema: "omni.foundation.authorization-scope.v1", contract_version: "1.0", action,
    resource: { resource_type: descriptor.resource_type, selector: { kind: "COLLECTION", resource_instance_digest: null } },
    data_scope: dataScope === null ? null : structuredClone(dataScope),
    data_scope_digest: dataScope === null ? null : dataScope.scope_digest,
    field_projection: fieldProjection === null ? null : structuredClone(fieldProjection),
    field_projection_digest: fieldProjection === null ? null : fieldProjectionDigest(fieldProjection),
    effective_freshness_class: descriptor.effective_category,
    approval_required: descriptor.effective_category === "CRITICAL_APPROVAL",
    not_after: notAfter, operation_digest: operationDigest, request_payload_digest: requestPayloadDigest,
    resource_attribute_digest: facts.digest, parent_scope_digest: null,
  };
  validateAuthorizationScope(scope, { effectiveAction: descriptor, resourceDescriptor, declaredFields: resourceDescriptor.attributes.map((item) => item.name) });
  return scope;
}

export function buildVerifiedContext(fixture, {
  action = READ_ACTION, resourceType = RESOURCE_TYPE, resourceFacts = null, principalOverrides = null,
  actorKind = "END_USER", withSession = true, withAssertion = true, dataScope = null,
  fieldProjection = null, invocationFieldProjection = null, invocationOverrides = null,
  effectiveNow = null, scopeNotAfter = null, envelopeNotAfter = null,
} = {}) {
  const decisionTime = effectiveNow ?? fixture.clock.wallTime();
  const deadlineDefault = wireTime(new Date(decisionTime.getTime() + 120_000));
  const resolvedEnvelopeNotAfter = envelopeNotAfter ?? deadlineDefault;
  const resolvedScopeNotAfter = scopeNotAfter ?? resolvedEnvelopeNotAfter;
  const descriptor = fixture.bundle.effective_actions.find((item) => item.action === action);
  const resourceDescriptor = fixture.manifest.resources.find((item) => item.resource_type === resourceType);
  if (resourceDescriptor === undefined) throw new Error(`missing resource descriptor for ${resourceType}`);
  const facts = resourceFacts ?? (resourceType === RESOURCE_TYPE
    ? { resource_id: "doc_1", version: "1", attributes: structuredClone(RESOURCE_FACTS_ATTRIBUTES) }
    : null);
  if (facts === null) throw new Error(`resourceFacts are required for ${resourceType}`);
  const scope = buildAuthorizationScope(fixture, {
    action, resourceFacts: facts, resourceDescriptor, fieldProjection, dataScope, notAfter: resolvedScopeNotAfter,
  });
  const actor = buildActorContext(fixture, { actorKind, principalOverrides, session: withSession, assertionReference: withAssertion });
  const invocation = {
    action, resource: structuredClone(scope.resource), resource_facts: structuredClone(facts),
    operation_digest: scope.operation_digest, request_payload_digest: scope.request_payload_digest,
    field_projection: invocationFieldProjection === null ? null : structuredClone(invocationFieldProjection),
  };
  if (invocationOverrides) Object.assign(invocation, invocationOverrides);
  const binding = buildRequestBinding({
    method: "POST", uri: "https://api.example.com/documents/doc_1",
    body: HttpBody.create(new Uint8Array()), semanticHeaders: {}, operationDigest: scope.operation_digest,
  });
  const iat = Math.floor(decisionTime.getTime() / 1000);
  const payload = {
    schema: "omni.foundation.context-envelope.v1", iss: WORKLOAD_ISSUER, sub: WORKLOAD_ID, aud: AUDIENCE,
    iat, nbf: iat, exp: iat + 120, not_after: resolvedEnvelopeNotAfter, jti: "ctx_jti_1",
    actor, assertion_digest: actor.execution.assertion_reference?.assertion_digest ?? null,
    authorization_scope: scope, request_binding: binding,
    policy_revision: fixture.head.policy_revision, trust_revision: fixture.head.trust_revision,
    identity_revision: actor.execution.identity_revision, fence_epoch: null, hop: 0,
    parent_envelope_digest: null, traceparent: TRACEPARENT, extensions: {},
  };
  const wire = signContextEnvelope(payload, { privateKeyJwk: privateJwk(CONTEXT_PRIVATE), kid: CONTEXT_KID });
  const context = verifyContextEnvelope(wire, {
    trustView: {
      getContextEnvelopeKey(kid) {
        if (kid !== CONTEXT_KID) throw new ContractError("unauthenticated", "unknown context envelope kid");
        return { ...CONTEXT_JWK };
      },
    },
    effectiveAction: descriptor,
    resourceDescriptor,
    declaredFields: resourceDescriptor.attributes.map((item) => item.name),
    expectedIssuer: WORKLOAD_ISSUER, expectedWorkloadId: WORKLOAD_ID, expectedAudience: AUDIENCE,
    effectiveNow: decisionTime,
  });
  return { context, invocation };
}

export function forgeEnvelopeBundle(fixture, envelopeBytes) {
  const digest = `sha256:${createHash("sha256").update(envelopeBytes).digest("hex")}`;
  const watermark = new SnapshotWatermark({
    policyRevision: Number(fixture.policyRevision), policyHeadRevision: Number(fixture.policyHeadRevision),
    identityRevision: Number(fixture.identityRevision), identityEpoch: Number(fixture.identityEpoch),
    trustRevision: Number(fixture.trustRevision), trustEpoch: 4,
    registrationRevision: Number(fixture.registrationRevision),
    revocationOrdinal: Number(fixture.revocationPage.next_cursor.split(":").at(-1)), digest,
  });
  return new VerifiedMaterialBundle({
    snapshotBytes: envelopeBytes, snapshotDigest: digest, watermark, trustDomain: TRUST_DOMAIN,
    serviceId: SERVICE_ID, workloadId: WORKLOAD_ID, attestationId: "att-persisted",
    issuedAt: parseSnapshotTime(fixture.issuedAt), validUntil: parseSnapshotTime(fixture.validUntil),
    maxStaleMs: fixture.maxStaleMs, capabilities: new Set(fixture.manifest.required_capabilities),
  });
}

function advancedClock(ms) {
  const clock = {
    wall: new Date(NOW.getTime() + ms), mono: 10_000_000_000n + BigInt(ms) * 1_000_000n,
    wallTime() { return new Date(this.wall.getTime()); }, monotonic() { return this.mono; },
    advance(amount) { this.wall = new Date(this.wall.getTime() + amount); this.mono += BigInt(amount) * 1_000_000n; },
    wallBack(amount) { this.wall = new Date(this.wall.getTime() - amount); },
    monotonicBack(amount) { this.mono -= BigInt(amount) * 1_000_000n; },
  };
  return clock;
}

function corruptSignature(signature) {
  const [header, payload, raw] = signature.split(".");
  const bytes = Buffer.from(raw, "base64url");
  bytes[0] ^= 0x01;
  return `${header}.${payload}.${bytes.toString("base64url")}`;
}

function rotatedRootFixture() {
  const newRootPrivate = privateKeyFor("fs03-rotated-root-v1");
  const newRootJwk = publicJwk(newRootPrivate);
  const root1 = rootRecord();
  const root2 = rootRecord({ rootId: "root_fs03_next", publicJwkValue: newRootJwk, rootRevision: "4" });
  const proof = buildRotationProof({
    oldRootDigest: root1.root_digest, newRootId: "root_fs03_next", newRootRevision: "4",
    newRootDigest: root2.root_digest, newPublicJwkValue: newRootJwk, newPrivate: newRootPrivate,
  });
  const rotatedBundle = buildTrustBundle({
    roots: [root1, root2], rootRotationProofs: [proof],
    keys: [
      keyRecord(CONTENT_KID, CONTENT_JWK, ["CONTENT"], { rootId: "root_fs03_next" }),
      keyRecord(ATTEST_KID, ATTEST_JWK, ["ATTESTATION"], { rootId: "root_fs03_next" }),
    ],
  });
  return buildFixture({ trustBundle: rotatedBundle });
}

function folderResource(ownerType = "STRING") {
  return {
    display_name: "Folder", resource_type: FOLDER_RESOURCE_TYPE,
    attributes: [
      { name: "folder_id", type: "STRING", required: true, sensitive: false },
      { name: "owner_id", type: ownerType, required: false, sensitive: false },
    ],
    data_scope_features: ["folder_id", "owner_id", "resource-instance-digest-v1"],
  };
}

function folderActionDescriptor() {
  return {
    ...actionDescriptor(FOLDER_ACTION, "LOCAL_READ", { sideEffect: false, idempotencyRequired: false, maxStaleMs: 300_000 }),
    resource_type: FOLDER_RESOURCE_TYPE,
  };
}

function multiResourceFixture({ clock = null, ownerType = "STRING" } = {}) {
  const manifest = buildManifest({
    actions: [...defaultManifestActions(), folderActionDescriptor()],
    resources: [...defaultManifestResources(), folderResource(ownerType)],
  });
  const md = manifest.manifest_digest;
  const rules = [
    ...defaultRules(),
    buildRule("rule_folder", {
      effect: "ALLOW", actions: [FOLDER_ACTION], resourceTypes: [FOLDER_RESOURCE_TYPE],
      conditions: expr("EQ", attr("RESOURCE_ATTRIBUTE", "folder_id"), lit("STRING", "folder_1")),
    }),
  ];
  const descriptors = [
    ...defaultDescriptors(md),
    buildEffectiveDescriptor(FOLDER_ACTION, {
      declaredCategory: "LOCAL_READ", effectiveMaxStaleMs: 300_000, manifestDigestValue: md,
      resourceType: FOLDER_RESOURCE_TYPE,
    }),
  ];
  return buildFixture({ ...(clock === null ? {} : { clock }), manifest, rules, descriptors });
}

function readResourceR2() {
  return {
    display_name: "Folder", resource_type: FOLDER_RESOURCE_TYPE,
    attributes: [
      { name: "document_id", type: "STRING", required: true, sensitive: false },
      { name: "owner_id", type: "STRING", required: true, sensitive: false },
      { name: "tags", type: "STRING_SET", required: false, sensitive: false },
      { name: "risk_score", type: "NUMBER", required: false, sensitive: false },
    ],
    data_scope_features: ["document_id", "owner_id", "tags", "resource-instance-digest-v1"],
  };
}

function staleScopeResourceTypeFixture() {
  const actions = defaultManifestActions().map((action) =>
    action.action === READ_ACTION ? { ...action, resource_type: FOLDER_RESOURCE_TYPE } : action);
  const manifest = buildManifest({
    actions,
    resources: [...defaultManifestResources(), readResourceR2()],
  });
  const md = manifest.manifest_digest;
  const descriptors = defaultDescriptors(md).map((descriptor) => descriptor.action === READ_ACTION
    ? buildEffectiveDescriptor(READ_ACTION, {
      declaredCategory: "LOCAL_READ", effectiveMaxStaleMs: 300_000,
      manifestDigestValue: md, resourceType: FOLDER_RESOURCE_TYPE,
    })
    : descriptor);
  return buildFixture({
    manifest, rules: defaultRules(), descriptors,
    policyRevision: "2", policyHeadRevision: "8", snapshotId: "snap-2",
  });
}

function staleScopeCategoryFixture() {
  const actions = defaultManifestActions().map((action) => action.action === READ_ACTION
    ? { ...action, declared_category: "FRESH_SENSITIVE", side_effect: false, idempotency_required: false, max_stale_ms: 0 }
    : action);
  const manifest = buildManifest({ actions });
  const md = manifest.manifest_digest;
  const descriptors = defaultDescriptors(md).map((descriptor) => descriptor.action === READ_ACTION
    ? buildEffectiveDescriptor(READ_ACTION, {
      declaredCategory: "FRESH_SENSITIVE", effectiveMaxStaleMs: 0, manifestDigestValue: md,
    })
    : descriptor);
  return buildFixture({
    manifest, rules: defaultRules(), descriptors,
    policyRevision: "2", policyHeadRevision: "8", snapshotId: "snap-2",
  });
}

export function fixtureForMutation(mutation, { clock = null } = {}) {
  const clockOption = clock === null ? {} : { clock };
  if (mutation === null || mutation === undefined) return buildFixture(clockOption);
  if (mutation === "multi_resource") return multiResourceFixture(clockOption);
  if (mutation === "resource_type_conflict") return multiResourceFixture({ ...clockOption, ownerType: "NUMBER" });
  if (mutation === "type_mismatch") {
    return buildFixture({
      ...clockOption,
      rules: [
        ...defaultRules(),
        buildRule("rule_bad_type", {
          effect: "ALLOW", actions: [READ_ACTION],
          conditions: expr("EQ", attr("RESOURCE_ATTRIBUTE", "risk_score"), lit("STRING", "not-a-number")),
        }),
      ],
    });
  }
  if (mutation === "empty_revocation") return buildFixture({ ...clockOption, revocationEntries: [] });
  if (mutation === "stale_scope_resource_type") return staleScopeResourceTypeFixture();
  if (mutation === "stale_scope_category_escalation") return staleScopeCategoryFixture();
  if (mutation === "rotated_root") return rotatedRootFixture();
  if (mutation === "unpinned_root") {
    const otherPrivate = privateKeyFor("fs03-other-root-v1");
    const otherJwk = publicJwk(otherPrivate);
    const unpinnedBundle = buildTrustBundle({
      roots: [rootRecord({ rootId: "root_other", publicJwkValue: otherJwk })],
      keys: [
        keyRecord(CONTENT_KID, CONTENT_JWK, ["CONTENT"], { rootId: "root_other" }),
        keyRecord(ATTEST_KID, ATTEST_JWK, ["ATTESTATION"], { rootId: "root_other" }),
      ],
    });
    return buildFixture({ trustBundle: unpinnedBundle });
  }
  if (mutation === "cold_start_1001") {
    const latest = buildRevocationEntry(1001);
    const page = buildRevocationPage({ entries: [latest], fromCursor: latest.cursor, nextCursor: latest.cursor, gap: true });
    return buildFixture({ revocationPage: page, registrationKwargs: { viewState: "REVOKED", viewRevision: "1" } });
  }
  if (mutation === "approval_not_promoted") {
    const md = buildFixture().manifestDigest;
    return buildFixture({
      rules: [buildRule("rule_read_approval", { effect: "APPROVAL_REQUIRED", actions: [READ_ACTION] })],
      descriptors: defaultDescriptors(md),
    });
  }
  if (mutation === "critical_missing_template") {
    const md = buildFixture().manifestDigest;
    const descriptors = defaultDescriptors(md).map((descriptor) => descriptor.action !== APPROVE_ACTION ? descriptor : buildEffectiveDescriptor(APPROVE_ACTION, {
      declaredCategory: "CRITICAL_APPROVAL", effectiveMaxStaleMs: 0, manifestDigestValue: md,
      oaCapability: OA_CAPABILITY, approvalRequestAction: REQUEST_APPROVAL_ACTION,
      approvalRequestFieldProjection: { fields: ["document_id", "owner_id"] },
    }));
    return buildFixture({ descriptors });
  }
  if (mutation === "undeclared_attribute") {
    return buildFixture({
      rules: [
        buildRule("rule_read", { effect: "ALLOW", actions: [READ_ACTION] }),
        buildRule("rule_bad_attr", {
          effect: "ALLOW", actions: [READ_ACTION],
          conditions: expr("EQ", attr("RESOURCE_ATTRIBUTE", "missing_attr"), lit("STRING", "x")),
        }),
      ],
    });
  }
  if (mutation === "cross_tenant_rule") {
    const md = buildFixture().manifestDigest;
    buildPolicyBundle({
      manifestDigestValue: md,
      rules: [buildRule("rule_other_tenant", {
        effect: "ALLOW", actions: [READ_ACTION],
        sourceScope: { scope_type: "CALLER", tenant_id: "other", caller_id: "portal", scope_key: "caller:other:portal" },
      })],
      descriptors: defaultDescriptors(md),
    });
    return buildFixture();
  }
  return buildFixture();
}

export async function bootstrapOutcome(fixture, harnessOptions = {}) {
  const harness = buildRuntimeHarness(fixture, harnessOptions);
  try {
    await harness.runtime.bootstrap();
    return { accepted: true, errorCode: null, harness };
  } catch (error) {
    if (!(error instanceof Error) || !("error_code" in error)) throw error;
    return { accepted: false, errorCode: String(error.error_code), harness };
  }
}

const RESPONSE_MUTATIONS = new Set([
  "request_digest", "request_id", "response_digest", "response_signature",
  "sdk_min_version", "issued_at_future", "attestation_signature", "attestation_head",
]);

export async function runSnapshotRecipe(recipe) {
  const kind = recipe.kind;
  const mutation = recipe.params?.mutation ?? null;
  if (kind === "bootstrap_accept" || kind === "bootstrap_reject") {
    if (kind === "bootstrap_reject" && mutation === "cross_tenant_rule") {
      try {
        fixtureForMutation("cross_tenant_rule");
      } catch (error) {
        if (error instanceof ContractError) return { accepted: false, error_code: String(error.error_code) };
        throw error;
      }
    }
    const fixture = fixtureForMutation(mutation);
    const harness = buildRuntimeHarness(fixture);
    if (kind === "bootstrap_reject" && mutation === "fresh_attestation_wrong_nonce") {
      harness.source.attestOutcomes.push(() => {
        const request = structuredClone(harness.source.attestRequests[harness.source.attestRequests.length - 1]);
        request.nonce = "B".repeat(24);
        return fixture.buildAttestationFor(request, { attestationId: "att-wrong", issuedAt: BASE_ISSUED_AT });
      });
    } else if (kind === "bootstrap_reject" && RESPONSE_MUTATIONS.has(mutation)) {
      const resign = ["sdk_min_version", "issued_at_future", "attestation_signature", "attestation_head"].includes(mutation);
      harness.source.bootstrapOutcomes.push(() => {
        const wire = harness.source.bootstrapRequests[harness.source.bootstrapRequests.length - 1];
        let response = fixture.buildBootstrapResponseFor(wire);
        if (mutation === "request_digest") response.request_digest = "sha256:" + "0".repeat(64);
        else if (mutation === "request_id") response.request_id = "req_other";
        else if (mutation === "response_digest") response.response_digest = "sha256:" + "1".repeat(64);
        else if (mutation === "response_signature") response.signatures = [corruptSignature(response.signatures[0])];
        else if (mutation === "sdk_min_version") response.sdk_min_version = "0.2.0";
        else if (mutation === "issued_at_future") response.issued_at = "2026-12-31T12:01:00.000Z";
        else if (mutation === "attestation_signature") response.policy_attestation.signatures = [corruptSignature(response.policy_attestation.signatures[0])];
        else if (mutation === "attestation_head") response.policy_attestation.head.policy_head_revision = "8";
        if (resign) response = resignBootstrapResponse(response);
        return response;
      });
    }
    try {
      await harness.runtime.bootstrap();
    } catch (error) {
      if (!(error instanceof Error) || !("error_code" in error)) throw error;
      return { accepted: false, error_code: String(error.error_code) };
    }
    if (kind === "bootstrap_reject") return { accepted: true, error_code: null };
    const snapshot = harness.materialSource.current();
    const accepted = harness.authority.lastAccepted;
    const views = snapshot.registrationSnapshot.entries.filter((entry) => entry.subject_type === "MICROFRONTEND");
    const result = {
      accepted: true, error_code: null,
      policy_revision: Number(snapshot.checkpoint.policyRevision),
      revocation_cursor: snapshot.checkpoint.revocationCursor,
      attestation_request_fields: Object.keys(harness.source.attestRequests[0]).sort(),
      verified_root_id: accepted.verifiedRootId,
      view_state: views.length > 0 ? views[0].state : null,
      resource_attribute_type_map: snapshot.resourceAttributeTypeMap(),
    };
    return result;
  }
  if (kind === "bootstrap_reject_persisted") {
    const binding = new PortBinding(TRUST_DOMAIN, SERVICE_ID, WORKLOAD_ID);
    const store = new FakeSnapshotStore(binding);
    if (mutation === "corrupted_checkpoint") {
      const fixture = buildFixture();
      const baseHarness = buildRuntimeHarness(fixture);
      await baseHarness.runtime.bootstrap();
      const envelopeBytes = baseHarness.store.bundle.snapshotBytes;
      await baseHarness.refresher.close(100);
      const corrupted = new Uint8Array(envelopeBytes);
      corrupted[Math.floor(corrupted.length / 2)] ^= 0xff;
      store.bundle = forgeEnvelopeBundle(fixture, corrupted);
      const outcome = await bootstrapOutcome(fixture, { store });
      return mapOutcome(outcome);
    }
    const first = mutation === "revision_rollback"
      ? buildFixture({
        snapshotId: "snap-2", policyRevision: "2", policyHeadRevision: "8", identityRevision: "13",
        registrationRevision: "10", trustRevision: "14", trustBundle: buildTrustBundle({ trustRevision: "14" }),
      })
      : buildFixture({
        revocationEntries: mutation === "warm_start_gap" ? [buildRevocationEntry(1), buildRevocationEntry(2)] : null,
      });
    const firstHarness = buildRuntimeHarness(first, { store });
    await firstHarness.runtime.bootstrap();
    await firstHarness.refresher.close(100);
    let candidate;
    if (mutation === "revision_rollback") candidate = buildFixture({ clock: advancedClock(1_000), snapshotId: "snap-3" });
    else if (mutation === "same_revision_different_content") candidate = buildFixture({ clock: advancedClock(1_000), snapshotId: "snap-2", bundleKwargs: { rbacCompilerOwner: "rbac_other" } });
    else if (mutation === "snapshot_id_reuse") candidate = buildFixture({ clock: advancedClock(1_000), policyRevision: "2", policyHeadRevision: "8", snapshotId: "snap-1" });
    else if (mutation === "warm_start_gap") candidate = buildFixture({ clock: advancedClock(1_000), snapshotId: "snap-2", revocationEntries: [buildRevocationEntry(1), buildRevocationEntry(2)], revocationGap: true });
    else throw new Error(`unknown persisted mutation ${mutation}`);
    const outcome = await bootstrapOutcome(candidate, { store });
    return mapOutcome(outcome);
  }
  if (kind === "refresh_accept") {
    const fixture = fixtureForMutation(mutation);
    const harness = buildRuntimeHarness(fixture);
    await harness.runtime.bootstrap();
    const first = harness.materialSource.current();
    const report = await harness.refresher.refreshNow("recipe");
    const second = harness.materialSource.current();
    const result = {
      accepted: report.errorCode === null, error_code: report.errorCode, outcome: report.outcome,
      new_attestation: second !== null && second.attestationId !== first.attestationId,
    };
    await harness.refresher.close(100);
    return result;
  }
  if (kind === "refresh_reject") {
    const fixture = buildFixture();
    const harness = buildRuntimeHarness(fixture);
    await harness.runtime.bootstrap();
    const prior = harness.authority.lastAttestation;
    harness.source.attestOutcomes.push(() => fixture.buildAttestationFor(
      harness.source.attestRequests[harness.source.attestRequests.length - 1],
      { attestationId: prior.attestation_id, issuedAt: prior.issued_at },
    ));
    const report = await harness.refresher.refreshNow("recipe-replay");
    await harness.refresher.close(100);
    return { accepted: report.errorCode === null, error_code: report.errorCode, outcome: report.outcome };
  }
  if (kind === "restart_accept") {
    const binding = new PortBinding(TRUST_DOMAIN, SERVICE_ID, WORKLOAD_ID);
    const store = new FakeSnapshotStore(binding);
    const firstHarness = buildRuntimeHarness(fixtureForMutation(mutation), { store });
    await firstHarness.runtime.bootstrap();
    const firstSnapshot = firstHarness.materialSource.current();
    await firstHarness.refresher.close(100);
    const candidate = fixtureForMutation(mutation, { clock: advancedClock(1_000) });
    const outcome = await bootstrapOutcome(candidate, { store });
    if (!outcome.accepted) return mapOutcome(outcome);
    const snapshot = outcome.harness.materialSource.current();
    const result = {
      accepted: true, error_code: null,
      new_attestation: snapshot.attestationId !== firstSnapshot.attestationId,
      revocation_cursor: snapshot.checkpoint.revocationCursor,
    };
    await outcome.harness.refresher.close(100);
    return result;
  }
  if (kind === "local_pep_accept" || kind === "local_pep_reject") {
    if (kind === "local_pep_reject") {
      const v1 = buildFixture();
      const h1 = buildRuntimeHarness(v1);
      await h1.runtime.bootstrap();
      const context = buildVerifiedContext(v1, { action: READ_ACTION });
      await h1.refresher.close(100);
      let v2;
      if (mutation === "stale_scope_resource_type" || mutation === "stale_scope_category_escalation") {
        v2 = fixtureForMutation(mutation);
      } else {
        throw new Error(`unknown stale scope mutation ${mutation}`);
      }
      const h2 = buildRuntimeHarness(v2);
      await h2.runtime.bootstrap();
      try {
        const decision = new LocalPep(h2.materialSource).authorize(context.context, context.invocation);
        return { authorized: true, error_code: null, decision: decision.decision };
      } catch (error) {
        if (error instanceof ContractError) return { authorized: false, error_code: String(error.error_code) };
        throw error;
      } finally {
        await h2.refresher.close(100);
      }
    }
    if (mutation !== "multi_resource") throw new Error(`unknown local pep mutation ${mutation}`);
    const fixture = fixtureForMutation(mutation);
    const harness = buildRuntimeHarness(fixture);
    try {
      await harness.runtime.bootstrap();
      const pep = new LocalPep(harness.materialSource);
      const read = buildVerifiedContext(fixture, { action: READ_ACTION });
      const readDecision = pep.authorize(read.context, read.invocation);
      const folder = buildVerifiedContext(fixture, {
        action: FOLDER_ACTION, resourceType: FOLDER_RESOURCE_TYPE,
        resourceFacts: { resource_id: "folder_1", version: "1", attributes: structuredClone(FOLDER_RESOURCE_FACTS_ATTRIBUTES) },
      });
      const folderDecision = pep.authorize(folder.context, folder.invocation);
      return {
        authorized: true, error_code: null,
        decisions: [readDecision.decision, folderDecision.decision],
        matched_rule_ids: [[...readDecision.matchedRuleIds], [...folderDecision.matchedRuleIds]],
      };
    } finally {
      await harness.refresher.close(100);
    }
  }
  throw new Error(`unknown snapshot recipe kind ${kind}`);
}

function mapOutcome(outcome) {
  return outcome.accepted
    ? { accepted: true, error_code: null }
    : { accepted: false, error_code: outcome.errorCode };
}
