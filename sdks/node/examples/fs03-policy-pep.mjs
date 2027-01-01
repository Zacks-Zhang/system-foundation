#!/usr/bin/env node
/**
 * Offline FS-03 policy material acceptance and LocalPep demonstration.
 *
 * Builds an ephemeral test-only signed snapshot in memory (fresh Ed25519 keys
 * generated for this process; no private key, token or credential is printed),
 * bootstraps the FS-01 Runtime through PolicySnapshotAuthority, prints the
 * LocalPep decisions for a LOCAL_READ ALLOW and a FRESH_SENSITIVE fail-closed,
 * refreshes an attestation and reports explicit UNCOVERED markers.
 *
 * Real Foundation online bootstrap/attestation, KMS/HSM, Keycloak/Postgres,
 * platform interoperability and complete provenance proofs remain UNCOVERED.
 * It contains no network call and no secret.
 */

import {
  generateKeyPairSync,
  createHash,
  sign as cryptoSign,
} from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  ContractError,
  HttpBody,
  buildRequestBinding,
  canonicalize,
  componentDigests,
  descriptorDigest,
  effectiveActionDigest,
  executionContextDigest,
  manifestDigest,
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
  SdkConfig,
} from "../dist/index.js";

const REPOSITORY = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const TRUST_DOMAIN = "trust_fs03_example";
const SERVICE_ID = "docs";
const WORKLOAD_ID = "wl_docs";
const TENANT_ID = "acme";
const CALLER_ID = "portal";
const USER_ID = "user_a";
const MEMBERSHIP_ID = "mem_a";
const ORG_UNIT_ID = "unit_a";
const READ_ACTION = "urn:omni:action:acme.docs:read";
const FRESH_ACTION = "urn:omni:action:acme.docs:fresh";
const RESOURCE_TYPE = "urn:omni:resource:acme.docs:document";
const SCOPE = { scope_type: "CALLER", tenant_id: TENANT_ID, caller_id: CALLER_ID, scope_key: "caller:acme:portal" };
const NOW = new Date("2026-12-31T12:00:00.000Z");
const NOT_BEFORE = "2026-12-31T11:00:00.000Z";
const VALID_UNTIL = "2026-12-31T12:02:00.000Z";
const ISSUED_AT = "2026-12-31T11:59:30.000Z";
const RECORDED_AT = "2026-12-31T11:59:00.000Z";
const MAX_STALE = 300_000;

function b64u(bytes) { return Buffer.from(bytes).toString("base64url"); }
function digest(domain, value) {
  const input = Buffer.concat([Buffer.from(domain, "utf8"), Buffer.from([0]), Buffer.from(canonicalize(value))]);
  return `sha256:${createHash("sha256").update(input).digest("hex")}`;
}
function keyPair() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const jwk = publicKey.export({ format: "jwk" });
  const privateJwkValue = privateKey.export({ format: "jwk" });
  const publicJwk = { kty: jwk.kty, crv: jwk.crv, x: jwk.x };
  return { privateKey, publicJwk, privateJwk: { ...publicJwk, d: privateJwkValue.d }, thumbprint: publicKeyThumbprint(publicJwk) };
}
function jws(privateKey, kid, typ, domain, payload, extra = {}) {
  const header = { alg: "EdDSA", kid, typ, contract_version: "1.0" };
  if (domain !== null) header.digest_domain = domain;
  Object.assign(header, extra);
  const headerSegment = b64u(canonicalize(header));
  const payloadSegment = b64u(payload);
  return `${headerSegment}.${payloadSegment}.${b64u(cryptoSign(null, Buffer.from(`${headerSegment}.${payloadSegment}`, "ascii"), privateKey))}`;
}
function canonicalSorted(values) {
  return values
    .map((item) => ({ item, key: Buffer.from(canonicalize(item)).toString("hex") }))
    .sort((left, right) => (left.key < right.key ? -1 : left.key > right.key ? 1 : 0))
    .map((entry) => entry.item);
}

function buildMaterials() {
  const root = keyPair();
  const contentKey = keyPair();
  const attestKey = keyPair();
  const contextKey = keyPair();
  const rootUsages = ["CONTENT", "ATTESTATION"];
  const rootDigest = trustRootDigest({ trust_domain: TRUST_DOMAIN, root_id: "root_example", usages: rootUsages, public_key_jwk: root.publicJwk });
  const pin = BootstrapTrustPin.fromMapping({
    trust_domain: TRUST_DOMAIN, root_id: "root_example", min_root_revision: "1", root_digest: rootDigest,
    public_key_jwk: root.publicJwk, public_key_thumbprint: root.thumbprint,
  });
  const keyRecord = (kid, pair, usages) => ({
    kid, root_id: "root_example", issuer: "https://trust.example.test", usages, public_key_jwk: pair.publicJwk,
    not_before: NOT_BEFORE, valid_until: VALID_UNTIL, state: "ACTIVE", key_revision: "1",
  });
  const trustBody = {
    schema: "omni.foundation.trust-bundle.v1", contract_version: "1.0", trust_domain: TRUST_DOMAIN,
    trust_scope: "GLOBAL", tenant_id: null, trust_revision: "7", issued_at: ISSUED_AT,
    not_before: NOT_BEFORE, valid_until: VALID_UNTIL, max_stale_ms: MAX_STALE,
    roots: [{ root_id: "root_example", root_revision: "1", root_digest: rootDigest, usages: rootUsages, public_key_jwk: root.publicJwk, not_before: NOT_BEFORE, valid_until: VALID_UNTIL, state: "ACTIVE" }],
    root_rotation_proofs: [],
    keys: [keyRecord("content-key-1", contentKey, ["CONTENT"]), keyRecord("attest-key-1", attestKey, ["ATTESTATION"])],
    issuer_trusts: [],
  };
  const trust = {
    ...trustBody, content_digest: digest(snapshotDomains.trustBundle, trustBody),
    content_signatures: [jws(contentKey.privateKey, "content-key-1", "omni-trust-bundle+jws", snapshotDomains.trustBundle, canonicalize(trustBody))],
  };

  const base = JSON.parse(readFileSync(path.join(REPOSITORY, "contract/generated/vectors/manifest.json"), "utf8"))
    .vectors.find((vector) => vector.vector_id === "manifest.accept.base").input.value;
  const manifest = structuredClone(base);
  manifest.events = [];
  manifest.usage_meters = [];
  manifest.environment_bindings = [];
  manifest.microfrontends = [];
  manifest.actions = [
    { action: READ_ACTION, resource_type: RESOURCE_TYPE, declared_category: "LOCAL_READ", side_effect: false, idempotency_required: false, max_stale_ms: 300_000, approval_template_id: null, approval_template_revision: null, request_schema: "sha256:" + "1".repeat(64) },
    { action: FRESH_ACTION, resource_type: RESOURCE_TYPE, declared_category: "FRESH_SENSITIVE", side_effect: true, idempotency_required: true, max_stale_ms: 0, approval_template_id: null, approval_template_revision: null, request_schema: "sha256:" + "2".repeat(64) },
  ];
  manifest.resources = [{
    display_name: "Document", resource_type: RESOURCE_TYPE,
    attributes: [{ name: "document_id", type: "STRING", required: true, sensitive: false }],
    data_scope_features: ["document_id"],
  }];
  const manifestBody = { ...manifest };
  delete manifestBody.manifest_digest;
  delete manifestBody.signatures;
  const md = manifestDigest(manifestBody);
  manifest.manifest_digest = md;
  manifest.signatures = [jws(contentKey.privateKey, "content-key-1", "omni-manifest+jws", "omni.foundation.manifest.v1", Buffer.from(md, "ascii"))];

  const workloadPreimage = {
    schema: "omni.foundation.workload-registration-descriptor.v1", contract_version: "1.0",
    workload_id: WORKLOAD_ID, registration_revision: "1", manifest_digest: md,
    workload_key_thumbprint: contentKey.thumbprint,
  };
  const workloadDescriptor = {
    ...workloadPreimage, descriptor_digest: descriptorDigest(workloadPreimage),
    signatures: [jws(contentKey.privateKey, "content-key-1", "omni-workload-registration-descriptor+jws", "omni.foundation.workload-registration.v1", canonicalize(workloadPreimage))],
  };

  const descriptor = (action, declared, maxStale) => {
    const body = {
      schema: "omni.foundation.effective-action-descriptor.v1", contract_version: "1.0", action,
      resource_type: RESOURCE_TYPE, declared_category: declared, effective_category: declared,
      effective_max_stale_ms: maxStale, approval_template_id: null, approval_template_revision: null,
      oa_capability: null, approval_request_action: null, approval_request_field_projection: null,
      manifest_digest: md, effective_revision: "1", action_descriptor_digest: "sha256:" + "0".repeat(64),
    };
    body.action_descriptor_digest = effectiveActionDigest(body);
    return body;
  };
  const descriptors = [descriptor(READ_ACTION, "LOCAL_READ", 300_000), descriptor(FRESH_ACTION, "FRESH_SENSITIVE", 0)];
  const rule = (ruleId, action) => ({
    rule_id: ruleId, rule_revision: "1", rule_origin: "DIRECT", effect: "ALLOW", principal_selector: null,
    actions: [action], resource_types: [RESOURCE_TYPE], conditions: null, data_scope: null, field_projection: null,
    module_ids: [], approval_template_id: null, approval_template_revision: null, source_role_binding_id: null,
    source_role_binding_revision: null, source_role_definition_revision: null, source_permission_id: null,
    source_scope: structuredClone(SCOPE), source_revision: "1",
    source_digest: digest("omni.foundation.policy-source.v1", { rule_id: ruleId }),
    not_before: null, expires_at: null, required_features: [],
  });
  const rules = [rule("rule_read", READ_ACTION), rule("rule_fresh", FRESH_ACTION)];
  const dependencies = [
    { scope: { scope_type: "GLOBAL", tenant_id: null, caller_id: null, scope_key: "global" }, revision: "1", digest: digest("omni.foundation.policy-source.v1", { scope: "global" }), rbac_input_digest: digest("omni.foundation.rbac-input.v1", { scope: "global" }) },
    { scope: { scope_type: "TENANT", tenant_id: TENANT_ID, caller_id: null, scope_key: `tenant:${TENANT_ID}` }, revision: "1", digest: digest("omni.foundation.policy-source.v1", { scope: "tenant" }), rbac_input_digest: digest("omni.foundation.rbac-input.v1", { scope: "tenant" }) },
    { scope: structuredClone(SCOPE), revision: "1", digest: digest("omni.foundation.policy-source.v1", { scope: "caller" }), rbac_input_digest: digest("omni.foundation.rbac-input.v1", { scope: "caller" }) },
  ];
  const compiler = { rbac_compiler_owner: "rbac_example", rbac_compiler_version: "rbac-to-policy.v1", rbac_compiler_revision: "1" };
  const sortedRules = canonicalSorted(rules);
  const sortedDescriptors = canonicalSorted(descriptors);
  const featureSet = new Set(sortedRules.flatMap((item) => item.required_features));
  const manifestEntries = sortedDescriptors.map((item) => ({ manifest_digest: item.manifest_digest, action: item.action }))
    .sort((left, right) => (left.manifest_digest < right.manifest_digest ? -1 : left.manifest_digest > right.manifest_digest ? 1 : left.action < right.action ? -1 : 1));
  const bundleBody = {
    schema: "omni.foundation.policy-bundle.v1", contract_version: "1.0", bundle_id: "bundle-example",
    scope: structuredClone(SCOPE), policy_revision: "1", created_at: ISSUED_AT, not_before: NOT_BEFORE,
    valid_until: VALID_UNTIL, max_stale_ms: MAX_STALE, default_effect: "DENY",
    rbac_compiler_owner: "rbac_example", rbac_compiler_version: "rbac-to-policy.v1", rbac_compiler_revision: "1",
    rbac_input_digest: digest("omni.foundation.rbac-input.v1", { bundle: "example" }),
    policy_dependencies: dependencies,
    composition_digest: digest("omni.foundation.policy-composition.v1", { policy_dependencies: dependencies, ...compiler, scope: structuredClone(SCOPE) }),
    rules: sortedRules, effective_actions: sortedDescriptors, required_features: canonicalSorted([...featureSet]),
    manifest_set_digest: digest("omni.foundation.manifest-set.v1", manifestEntries),
  };
  const bundle = {
    ...bundleBody, content_digest: digest("omni.foundation.policy-bundle.v1", bundleBody),
    content_signatures: [jws(contentKey.privateKey, "content-key-1", "omni-policy-bundle+jws", "omni.foundation.policy-bundle.v1", canonicalize(bundleBody))],
  };

  const window = { not_before: NOT_BEFORE, valid_until: VALID_UNTIL };
  const identityBody = {
    schema: "omni.foundation.identity-snapshot.v1", contract_version: "1.0", scope: structuredClone(SCOPE),
    identity_revision: "12", identity_epoch: "3", issued_at: ISSUED_AT, not_before: NOT_BEFORE,
    valid_until: VALID_UNTIL, max_stale_ms: MAX_STALE,
    clients: [{ mapping_id: "map_a", client_id: "client_a", caller_id: CALLER_ID, state: "ACTIVE", revision: "1", ...window }],
    callers: [{ caller_id: CALLER_ID, state: "ACTIVE", revision: "1", ...window }],
    users: [{ user_id: USER_ID, state: "ACTIVE", revision: "1", ...window }],
    memberships: [{ membership_id: MEMBERSHIP_ID, user_id: USER_ID, org_unit_ids: [ORG_UNIT_ID], state: "ACTIVE", revision: "1", ...window }],
    org_units: [{ tenant_id: TENANT_ID, org_unit_id: ORG_UNIT_ID, state: "ACTIVE", revision: "1", ...window }],
    sessions: [{ session_id: "sess_a", session_epoch: "1", user_id: USER_ID, caller_id: CALLER_ID, state: "ACTIVE", revision: "1", ...window }],
    delegations: [],
  };
  const identity = {
    ...identityBody, content_digest: digest(snapshotDomains.identitySnapshot, identityBody),
    content_signatures: [jws(contentKey.privateKey, "content-key-1", "omni-identity-snapshot+jws", snapshotDomains.identitySnapshot, canonicalize(identityBody))],
  };

  const entries = [
    { subject_type: "MANIFEST", subject_id: "manifest-" + md.slice(7), subject_digest: md, state: "ACTIVE", revision: "7", ...window, descriptor: structuredClone(manifest) },
    { subject_type: "WORKLOAD", subject_id: WORKLOAD_ID, subject_digest: workloadDescriptor.descriptor_digest, state: "ACTIVE", revision: "1", ...window, descriptor: structuredClone(workloadDescriptor) },
  ];
  const subjects = entries.map((entry) => ({ subject_type: entry.subject_type, subject_id: entry.subject_id, subject_digest: entry.subject_digest }));
  const registrationBody = {
    schema: "omni.foundation.registration-snapshot.v1", contract_version: "1.0", scope: structuredClone(SCOPE),
    registration_revision: "5",
    coverage: { requesting_workload_id: WORKLOAD_ID, required_subjects_digest: registrationCoverageDigest(subjects).digest, policy_manifest_count: 1, workload_count: 1, portal_view_count: 0 },
    entries,
  };
  const registration = {
    ...registrationBody, snapshot_digest: digest(snapshotDomains.registrationSnapshot, registrationBody),
    signatures: [jws(attestKey.privateKey, "attest-key-1", "omni-registration-snapshot+jws", snapshotDomains.registrationSnapshot, canonicalize(registrationBody))],
  };

  const revocationBody = {
    schema: "omni.foundation.revocation.v1", contract_version: "1.0", revocation_id: "rev-session-1",
    scope: structuredClone(SCOPE), subject_type: "SESSION", subject_id: "sess_old", subject_digest: null,
    subject_revision: null, subject_epoch: "1", reason_code: "SESSION_LOGOUT",
    effective_at: RECORDED_AT, recorded_at: RECORDED_AT, cursor: "rev:caller:acme:portal:1", previous_cursor: null,
  };
  const revocation = {
    ...revocationBody, revocation_digest: digest(snapshotDomains.revocation, revocationBody),
    signatures: [jws(contentKey.privateKey, "content-key-1", "omni-revocation+jws", snapshotDomains.revocation, canonicalize(revocationBody))],
  };
  const pageBody = {
    schema: "omni.foundation.revocation-page.v1", contract_version: "1.0", scope: structuredClone(SCOPE),
    from_cursor: "rev:caller:acme:portal:1", next_cursor: "rev:caller:acme:portal:1", entries: [revocation], gap: false,
  };
  const page = {
    ...pageBody, page_digest: digest(snapshotDomains.revocationPage, pageBody),
    signatures: [jws(contentKey.privateKey, "content-key-1", "omni-revocation-page+jws", snapshotDomains.revocationPage, canonicalize(pageBody))],
  };
  const content = { policy_bundle: bundle, trust_bundle: trust, identity_snapshot: identity, registration_snapshot: registration, revocation_page: page };
  const headBody = {
    schema: "omni.foundation.snapshot-head.v1", contract_version: "1.0", scope: structuredClone(SCOPE),
    snapshot_id: "snap-example-1", identity_revision: "12", identity_epoch: "3", policy_revision: "1",
    policy_head_revision: "7", policy_dependencies: structuredClone(bundle.policy_dependencies),
    policy_composition_digest: bundle.composition_digest, trust_revision: "7", registration_revision: "5",
    registration_snapshot_digest: registration.snapshot_digest, revocation_cursor: "rev:caller:acme:portal:1",
    manifest_set_digest: bundle.manifest_set_digest, snapshot_digest: snapshotContentDigest(content).digest,
  };
  const head = {
    ...headBody, head_digest: digest(snapshotDomains.snapshotHead, headBody),
    head_signatures: [jws(attestKey.privateKey, "attest-key-1", "omni-snapshot-head+jws", snapshotDomains.snapshotHead, canonicalize(headBody))],
  };
  return { pin, content, head, contentKey, attestKey, contextKey, manifest, bundle, descriptors, resourceDescriptor: manifest.resources[0] };
}

class ExampleSource {
  constructor(materials) {
    this.materials = materials;
    this.productionBacked = false;
    this.serial = 0;
    this.attestRequests = [];
  }
  attestation(request) {
    this.serial += 1;
    const issuedAt = `2026-12-31T11:59:30.${String(this.serial).padStart(3, "0")}Z`;
    const { content, head, attestKey } = this.materials;
    const body = {
      schema: "omni.foundation.policy-attestation.v1", contract_version: "1.0",
      attestation_id: `att-example-${this.serial}`, snapshot_id: request.snapshot_id,
      scope: structuredClone(head.scope), issued_at: issuedAt, not_before: issuedAt,
      valid_until: VALID_UNTIL, max_stale_ms: MAX_STALE,
      content_digest: snapshotContentDigest(content).digest, component_digests: componentDigests(content),
      head: structuredClone(head), request_id: request.request_id, workload_id: request.workload_id,
      nonce: request.nonce, request_digest: digest(snapshotDomains.attestationRequest, request),
    };
    return {
      ...body, attestation_digest: digest(snapshotDomains.policyAttestation, body),
      signatures: [jws(attestKey.privateKey, "attest-key-1", "omni-policy-attestation+jws", snapshotDomains.policyAttestation, canonicalize(body), { attestation_id: body.attestation_id })],
    };
  }
  async bootstrap(request) {
    this.attestRequests.push(structuredClone(request));
    const { content, head, contentKey } = this.materials;
    const pseudo = {
      schema: "omni.foundation.attestation-request.v1", contract_version: "1.0", snapshot_id: head.snapshot_id,
      workload_id: request.workload_id, request_id: request.request_id, nonce: request.nonce, known_content_digest: head.snapshot_digest,
    };
    const body = {
      schema: "omni.foundation.bootstrap-response.v1", contract_version: "1.0", request_id: request.request_id,
      request_digest: digest(snapshotDomains.bootstrapRequest, request), nonce: request.nonce,
      workload_id: request.workload_id, trust_bundle: structuredClone(content.trust_bundle),
      snapshot_head: structuredClone(head), snapshot_content: structuredClone(content),
      policy_attestation: this.attestation(pseudo), sdk_min_version: "0.1.0", issued_at: ISSUED_AT, valid_until: VALID_UNTIL,
    };
    const responseDigest = digest("omni.foundation.bootstrap-response.v1", body);
    return {
      ...body, response_digest: responseDigest,
      signatures: [jws(contentKey.privateKey, "content-key-1", "omni-bootstrap-response+jws", null, Buffer.from(responseDigest, "ascii"), { response_digest: responseDigest })],
    };
  }
  async head() { return structuredClone(this.materials.head); }
  async snapshot() { return structuredClone(this.materials.content); }
  async attest(request) { this.attestRequests.push(structuredClone(request)); return this.attestation(request); }
  async revocations() { return structuredClone(this.materials.content.revocation_page); }
}

function verifiedContext(materials, action) {
  const { head, bundle, resourceDescriptor, contextKey } = materials;
  const descriptor = bundle.effective_actions.find((item) => item.action === action);
  const facts = { resource_id: "doc_1", version: "1", attributes: { document_id: "doc_1" } };
  const factsDigest = validateResourceFacts(facts, { resourceDescriptor }).digest;
  const scope = {
    schema: "omni.foundation.authorization-scope.v1", contract_version: "1.0", action,
    resource: { resource_type: RESOURCE_TYPE, selector: { kind: "COLLECTION", resource_instance_digest: null } },
    data_scope: null, data_scope_digest: null, field_projection: null, field_projection_digest: null,
    effective_freshness_class: descriptor.effective_category,
    approval_required: descriptor.effective_category === "CRITICAL_APPROVAL",
    not_after: VALID_UNTIL, operation_digest: "sha256:" + "2".repeat(64),
    request_payload_digest: "sha256:" + "3".repeat(64), resource_attribute_digest: factsDigest,
    parent_scope_digest: null,
  };
  validateAuthorizationScope(scope, { effectiveAction: descriptor, resourceDescriptor, declaredFields: ["document_id"] });
  const principal = {
    schema: "omni.foundation.principal-context.v1", contract_version: "1.0", tenant_id: TENANT_ID, caller_id: CALLER_ID,
    actor_kind: "END_USER", client: { client_id: "client_a", mapping_id: "map_a" },
    end_user: { user_id: USER_ID, membership_id: MEMBERSHIP_ID, org_unit_ids: [ORG_UNIT_ID] }, extensions: {},
  };
  const execution = {
    schema: "omni.foundation.execution-context.v1", contract_version: "1.0",
    principal_digest: principalContextDigest(principal),
    session: { session_id: "sess_a", session_epoch: "1", session_revision: "1", state: "ACTIVE" },
    delegation: null,
    assertion_reference: { actor_issuer: "https://issuer.example.com", actor_issuer_key_thumbprint: contextKey.thumbprint, assertion_digest: "sha256:" + "9".repeat(64) },
    identity_revision: "12", identity_epoch: "3", extensions: {},
  };
  const actor = {
    schema: "omni.foundation.actor-context.v1", contract_version: "1.0", principal, execution,
    principal_digest: execution.principal_digest, execution_context_digest: executionContextDigest(execution),
  };
  const iat = Math.floor(NOW.getTime() / 1000);
  const payload = {
    schema: "omni.foundation.context-envelope.v1", iss: "https://issuer.example.com", sub: WORKLOAD_ID,
    aud: "https://api.example.com", iat, nbf: iat, exp: iat + 120, not_after: VALID_UNTIL, jti: "ctx_jti_example",
    actor, assertion_digest: execution.assertion_reference.assertion_digest, authorization_scope: scope,
    request_binding: buildRequestBinding({
      method: "POST", uri: "https://api.example.com/documents/doc_1", body: HttpBody.create(new Uint8Array()),
      semanticHeaders: {}, operationDigest: scope.operation_digest,
    }),
    policy_revision: head.policy_revision, trust_revision: head.trust_revision, identity_revision: "12",
    fence_epoch: null, hop: 0, parent_envelope_digest: null,
    traceparent: "00-" + "1".repeat(32) + "-" + "2".repeat(16) + "-01", extensions: {},
  };
  const wire = signContextEnvelope(payload, { privateKeyJwk: contextKey.privateJwk, kid: "ctx-key-1" });
  const context = verifyContextEnvelope(wire, {
    trustView: { getContextEnvelopeKey() { return { ...contextKey.publicJwk }; } },
    effectiveAction: descriptor, resourceDescriptor, declaredFields: ["document_id"],
    expectedIssuer: "https://issuer.example.com", expectedWorkloadId: WORKLOAD_ID,
    expectedAudience: "https://api.example.com", effectiveNow: NOW,
  });
  const invocation = {
    action, resource: structuredClone(scope.resource), resource_facts: facts,
    operation_digest: scope.operation_digest, request_payload_digest: scope.request_payload_digest, field_projection: null,
  };
  return { context, invocation };
}

async function main() {
  const materials = buildMaterials();
  const clock = {
    wall: new Date(NOW.getTime()), mono: 10_000_000_000n,
    wallTime() { return new Date(this.wall.getTime()); }, monotonic() { return this.mono; },
    advance(ms) { this.wall = new Date(this.wall.getTime() + ms); this.mono += BigInt(ms) * 1_000_000n; },
  };
  const binding = new PortBinding(TRUST_DOMAIN, SERVICE_ID, WORKLOAD_ID);
  let stored = null;
  const store = {
    binding, productionBacked: false, persistent: false, atomicCompareAndSave: false,
    async load() { return stored; },
    async compareAndSave(expected, bundle) {
      if (expected !== null && stored !== null && expected !== stored.watermark) throw new ContractError("revision_conflict", "stale");
      stored = bundle;
      return bundle.watermark;
    },
  };
  const source = new ExampleSource(materials);
  const materialConfig = new PolicyMaterialConfig({
    serviceId: SERVICE_ID, workloadId: WORKLOAD_ID, trustDomain: TRUST_DOMAIN, snapshotScope: SCOPE,
    source, snapshotStore: store, clock,
  });
  const authority = new PolicySnapshotAuthority(materialConfig);
  const config = SdkConfig.forTestsOnly({
    serviceId: SERVICE_ID, workloadId: WORKLOAD_ID,
    manifestBytes: new Uint8Array(canonicalize(materials.manifest)),
    manifestSourceVersion: materials.manifest.manifest_revision,
    coreEndpoints: [
      new CoreEndpoint(EndpointPurpose.BOOTSTRAP, "https://core.example.test/bootstrap"),
      new CoreEndpoint(EndpointPurpose.ATTESTATION, "https://core.example.test/attest"),
      new CoreEndpoint(EndpointPurpose.SNAPSHOT, "https://core.example.test/snapshot"),
    ],
    requiredCapabilities: new Set(materials.manifest.required_capabilities),
    requiredKeyPurposes: new Set([KeyPurpose.CONTEXT_ENVELOPE]),
    trustDomain: TRUST_DOMAIN, rootPin: materials.pin, minTrustRevision: 1, trustEpoch: 1,
    clock,
    keyProvider: {
      binding, purposes: new Set([KeyPurpose.CONTEXT_ENVELOPE]), productionBacked: false,
      async sign() { throw new ContractError("invalid_request", "example key provider does not sign"); },
      async publicMetadata() { throw new ContractError("invalid_request", "example key provider has no metadata"); },
    },
    snapshotStore: store,
    replayStore: {
      binding, productionBacked: false, persistentCrossInstance: false, atomic: false,
      async consume() { throw new ContractError("invalid_request", "example replay store is unused"); },
    },
    httpTransport: {
      binding, purposes: new Set(Object.values(EndpointPurpose)), productionBacked: false,
      async send() { throw new ContractError("invalid_request", "example transport is unused"); },
    },
    bootstrapAuthority: authority,
    httpLimits: new HttpLimits(50, 100, 100, 100, 300, 1_000_000, 1_000_000),
    limits: new RuntimeLimits({
      bootstrapTimeoutMs: 1_000, refreshTimeoutMs: 1_000, refreshIntervalMs: 60_000,
      maxBootstrapAttempts: 1, retryBackoffMs: 1, maxManifestBytes: 1_000_000, maxInFlight: 2, maxWaiters: 4,
    }),
  });
  const runtime = new Runtime(config);
  const refresher = new PolicyRefresher(runtime);
  await runtime.bootstrap();
  const materialSource = refresher.materialSource;
  const pep = new LocalPep(materialSource);
  const read = verifiedContext(materials, READ_ACTION);
  const readDecision = pep.authorize(read.context, read.invocation).toMapping();
  const fresh = verifiedContext(materials, FRESH_ACTION);
  const freshDecision = pep.authorize(fresh.context, fresh.invocation).toMapping();
  const first = materialSource.current();
  const report = await refresher.refreshNow("example");
  const second = materialSource.current();
  await refresher.close(100);
  return {
    runtime_state_after_bootstrap: "READY",
    local_read_decision: readDecision,
    fresh_sensitive_decision: freshDecision,
    refresh_outcome: report.outcome,
    refresh_attestation_advanced: second.attestationId !== first.attestationId,
    test_only_fixture: true,
    REAL_FOUNDATION_ONLINE_ATTESTATION: "UNCOVERED",
    REAL_PLATFORM_INTEROP: "UNCOVERED",
    PRODUCTION_KMS: "UNCOVERED",
    FULL_PROVENANCE_CONTEXT: "UNCOVERED",
    FRESH_FACTS: "UNCOVERED",
  };
}

process.stdout.write(`${JSON.stringify(await main(), null, 2)}\n`);
