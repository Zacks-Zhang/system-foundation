// Executable trust/snapshot example. Every key and bundle here is a throwaway
// test fixture built at runtime; nothing is a production TrustBundle, pin or KMS.
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";

import {
  applyRevocationPage,
  canonicalize,
  attestationRequestDigest,
  effectiveActionDigest,
  loadSnapshot,
  manifestDigest,
  matchOrgUnit,
  parseSnapshotTime,
  snapshotContentDigest,
  validateBootstrapPin,
  validatePolicyAttestation,
  validateSnapshotHead,
  validateTrustBundle,
} from "../dist/index.js";
import { signWorkloadRegistrationDescriptor } from "../dist/index.js";

const NOW = parseSnapshotTime("2026-12-10T00:04:00.000Z");
const ISSUED = "2026-12-10T00:00:00.000Z";
const VALID_UNTIL = "2026-12-11T00:00:00.000Z";
const SCOPE = { scope_type: "CALLER", tenant_id: "acme", caller_id: "portal", scope_key: "caller:acme:portal" };
const TRUST_DOMAIN = "foundation-example";
const encoder = new TextEncoder();

const b64 = (bytes) => Buffer.from(bytes).toString("base64url");
const jwk = (privateKey) => {
  const publicBytes = ed25519.getPublicKey(privateKey);
  return { kty: "OKP", crv: "Ed25519", x: b64(publicBytes) };
};
const thumbprint = (key) => b64(sha256(encoder.encode(JSON.stringify({ crv: key.crv, kty: key.kty, x: key.x }))));
const canonical = (value) => canonicalize(value);
const digest = (domain, value) => "sha256:" + bytesToHex(sha256(concat(utf8(domain), new Uint8Array([0]), canonical(value))));
const utf8 = (text) => encoder.encode(text);
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
};
const sign = (privateKey, kid, typ, domain, payload, extra = {}) => {
  const header = { alg: "EdDSA", kid, typ, contract_version: "1.0", digest_domain: domain, ...extra };
  const signingInput = utf8(`${b64(canonical(header))}.${b64(payload)}`);
  return `${b64(canonical(header))}.${b64(payload)}.${b64(ed25519.sign(signingInput, privateKey))}`;
};
const signed = (body, domain, digestField, signatureField, typ, privateKey, kid, extra) => {
  const payload = canonical(body);
  return { ...body, [digestField]: digest(domain, body), [signatureField]: [sign(privateKey, kid, typ, domain, payload, extra)] };
};

const rootKey = ed25519.keygen().secretKey;
const contentKey = ed25519.keygen().secretKey;
const attestKey = ed25519.keygen().secretKey;
const revokeKey = ed25519.keygen().secretKey;
const workloadKey = ed25519.keygen().secretKey;
const rootPublic = jwk(rootKey);
const keyRecord = (kid, privateKey, usages, issuer) => ({
  kid, root_id: "root-example", issuer, usages, public_key_jwk: jwk(privateKey),
  not_before: ISSUED, valid_until: VALID_UNTIL, state: "ACTIVE", key_revision: "1",
});
const root = {
  root_id: "root-example", root_revision: "1", usages: ["CONTENT", "ATTESTATION", "WORKLOAD"], public_key_jwk: rootPublic,
  not_before: ISSUED, valid_until: VALID_UNTIL, state: "ACTIVE",
};
root.root_digest = digest("omni.foundation.trust-root-pin.v1", {
  trust_domain: TRUST_DOMAIN, root_id: root.root_id, usages: root.usages, public_key_jwk: rootPublic,
});
const trustBundle = signed({
  schema: "omni.foundation.trust-bundle.v1", contract_version: "1.0", trust_domain: TRUST_DOMAIN, trust_scope: "GLOBAL",
  tenant_id: null, trust_revision: "1", issued_at: ISSUED, not_before: ISSUED, valid_until: VALID_UNTIL, max_stale_ms: 300000,
  roots: [root], root_rotation_proofs: [], issuer_trusts: [],
  keys: [
    keyRecord("content-key", contentKey, ["CONTENT"], "https://issuer.example.test"),
    keyRecord("attest-key", attestKey, ["ATTESTATION"], "https://issuer.example.test"),
    keyRecord("revoke-key", revokeKey, ["CONTENT", "ATTESTATION"], "https://issuer.example.test"),
    keyRecord("workload-key", workloadKey, ["WORKLOAD"], "https://issuer.workload.example.test"),
  ],
}, "omni.foundation.trust-bundle.v1", "content_digest", "content_signatures", "omni-trust-bundle+jws", contentKey, "content-key");
const pin = {
  trust_domain: TRUST_DOMAIN, root_id: root.root_id, min_root_revision: "1", root_digest: root.root_digest,
  public_key_jwk: rootPublic, public_key_thumbprint: thumbprint(rootPublic),
};
const state = { state: "ACTIVE", revision: "1", not_before: ISSUED, valid_until: VALID_UNTIL };
const identity = signed({
  schema: "omni.foundation.identity-snapshot.v1", contract_version: "1.0", scope: SCOPE, identity_revision: "1",
  identity_epoch: "1", issued_at: ISSUED, not_before: ISSUED, valid_until: VALID_UNTIL, max_stale_ms: 300000,
  clients: [], callers: [], users: [{ user_id: "u-1", ...state }],
  memberships: [{ membership_id: "m-1", user_id: "u-1", org_unit_ids: ["ou-eng"], ...state }],
  org_units: [{ tenant_id: "acme", org_unit_id: "ou-eng", ...state }], sessions: [], delegations: [],
}, "omni.foundation.identity-snapshot.v1", "content_digest", "content_signatures", "omni-identity-snapshot+jws", contentKey, "content-key");
const revocation = signed({
  schema: "omni.foundation.revocation.v1", contract_version: "1.0", revocation_id: "rev-1", scope: SCOPE,
  subject_type: "SESSION", subject_id: "sess-old", subject_digest: null, subject_revision: null, subject_epoch: "1",
  reason_code: "SESSION_LOGOUT", effective_at: ISSUED, recorded_at: ISSUED, cursor: "rev:caller:acme:portal:1", previous_cursor: null,
}, "omni.foundation.revocation.v1", "revocation_digest", "signatures", "omni-revocation+jws", revokeKey, "revoke-key");
const page = signed({
  schema: "omni.foundation.revocation-page.v1", contract_version: "1.0", scope: SCOPE,
  from_cursor: "rev:caller:acme:portal:1", next_cursor: "rev:caller:acme:portal:1", entries: [revocation], gap: false,
}, "omni.foundation.revocation-page.v1", "page_digest", "signatures", "omni-revocation-page+jws", revokeKey, "revoke-key");
const actionUrn = "urn:omni:action:acme.docs:read";
const workloadPublic = jwk(workloadKey);
const workloadThumbprint = thumbprint(workloadPublic);
const manifestBody = {
  schema: "omni.foundation.manifest.v1", contract_version: "1.0", required_features: [], min_reader_minor: 0,
  publisher_id: "pub-example", module_id: "docs", module_namespace: "acme.docs", module_version: "1.0.0",
  manifest_revision: "1", created_at: ISSUED,
  workload: {
    workload_id: "wl-api", issuer: "https://issuer.workload.example.test",
    default_audiences: ["https://api.example.test"], key_thumbprints: [workloadThumbprint],
  },
  apis: [{
    api_id: "documents", api_version: "1.0.0", protocol: "HTTP", base_uri: "https://api.example.test",
    operations: [{ operation_id: "read_document", action: actionUrn, method: "GET", path: "/documents" }],
  }],
  sdk_requirements: [{
    language: "TYPESCRIPT", package_name: "@foundation/sdk-core", package_version: ">=1.0.0 <2.0.0",
    min_contract_major: 1, min_contract_minor: 0,
  }],
  required_capabilities: [],
  resources: [{
    resource_type: "urn:omni:resource:acme.docs:document", display_name: "Document",
    attributes: [], data_scope_features: [],
  }],
  actions: [{
    action: actionUrn, resource_type: "urn:omni:resource:acme.docs:document", declared_category: "LOCAL_READ",
    side_effect: false, max_stale_ms: 300000, approval_template_id: null, approval_template_revision: null,
    idempotency_required: false, request_schema: "sha256:" + "11".repeat(32),
  }],
  hooks: [], microfrontends: [], events: [], usage_meters: [],
  reconciliation: { idempotency_scope: "MODULE", max_clock_skew_ms: 5000 }, extensions: {},
};
const coveredManifestDigest = manifestDigest(manifestBody);
const manifest = {
  ...manifestBody, manifest_digest: coveredManifestDigest,
  signatures: [sign(contentKey, "content-key", "omni-manifest+jws", "omni.foundation.manifest.v1", canonical(manifestBody))],
};
const effectiveAction = {
  schema: "omni.foundation.effective-action-descriptor.v1", contract_version: "1.0", action: actionUrn,
  resource_type: "urn:omni:resource:acme.docs:document", declared_category: "LOCAL_READ",
  effective_category: "LOCAL_READ", effective_max_stale_ms: 300000, approval_template_id: null,
  approval_template_revision: null, oa_capability: null, approval_request_action: null,
  approval_request_field_projection: null, action_descriptor_digest: "sha256:" + "00".repeat(32),
  manifest_digest: coveredManifestDigest, effective_revision: "1",
};
effectiveAction.action_descriptor_digest = effectiveActionDigest(effectiveAction);
const descriptor = signWorkloadRegistrationDescriptor(
  {
    schema: "omni.foundation.workload-registration-descriptor.v1", contract_version: "1.0", workload_id: "wl-api",
    registration_revision: "4", manifest_digest: coveredManifestDigest, workload_key_thumbprint: workloadThumbprint,
  },
  { privateKeyJwk: { ...workloadPublic, d: b64(workloadKey) }, kid: "workload-key", typ: "omni-workload-registration-descriptor+jws" },
);
const manifestSubject = {
  subject_type: "MANIFEST", subject_id: "manifest-" + coveredManifestDigest.slice(7), subject_digest: coveredManifestDigest,
};
const workloadSubject = { subject_type: "WORKLOAD", subject_id: "wl-api", subject_digest: descriptor.descriptor_digest };
const registration = signed({
  schema: "omni.foundation.registration-snapshot.v1", contract_version: "1.0", scope: SCOPE, registration_revision: "1",
  coverage: {
    requesting_workload_id: "wl-api",
    required_subjects_digest: digest(
      "omni.foundation.registration-coverage.v1",
      [manifestSubject, workloadSubject].sort((left, right) => Buffer.compare(canonical(left), canonical(right))),
    ),
    policy_manifest_count: 1, workload_count: 1, portal_view_count: 0,
  },
  entries: [
    { ...manifestSubject, state: "ACTIVE", revision: "1", not_before: ISSUED, valid_until: VALID_UNTIL, descriptor: manifest },
    { ...workloadSubject, state: "ACTIVE", revision: "4", not_before: ISSUED, valid_until: VALID_UNTIL, descriptor },
  ],
}, "omni.foundation.registration-snapshot.v1", "snapshot_digest", "signatures", "omni-registration-snapshot+jws", attestKey, "attest-key");
const rbacInputDigest = digest("omni.foundation.rbac-input.v1", { role_definitions: [], role_bindings: [] });
const dependencies = [
  { scope_type: "GLOBAL", tenant_id: null, caller_id: null, scope_key: "global" },
  { scope_type: "TENANT", tenant_id: "acme", caller_id: null, scope_key: "tenant:acme" },
  SCOPE,
].map((scope) => ({
  scope, revision: "1",
  digest: digest("omni.foundation.policy-fragment.v1", { scope: scope.scope_key }),
  rbac_input_digest: rbacInputDigest,
}));
const policyBundle = signed({
  schema: "omni.foundation.policy-bundle.v1", contract_version: "1.0", bundle_id: "bundle-example", scope: SCOPE,
  policy_revision: "1", created_at: ISSUED, not_before: ISSUED, valid_until: VALID_UNTIL, max_stale_ms: 300000,
  default_effect: "DENY", rbac_compiler_owner: "foundation", rbac_compiler_version: "rbac-to-policy.v1",
  rbac_compiler_revision: "1", rbac_input_digest: rbacInputDigest, policy_dependencies: dependencies,
  composition_digest: digest("omni.foundation.policy-composition.v1", {
    scope: SCOPE, rbac_compiler_owner: "foundation", rbac_compiler_revision: "1",
    rbac_compiler_version: "rbac-to-policy.v1", policy_dependencies: dependencies,
  }),
  rules: [], effective_actions: [effectiveAction], required_features: [],
  manifest_set_digest: digest(
    "omni.foundation.manifest-set.v1", [{ manifest_digest: coveredManifestDigest, action: actionUrn }],
  ),
}, "omni.foundation.policy-bundle.v1", "content_digest", "content_signatures", "omni-policy-bundle+jws", contentKey, "content-key");
const content = { policy_bundle: policyBundle, trust_bundle: trustBundle, identity_snapshot: identity, registration_snapshot: registration, revocation_page: page };
const snapshotDigest = snapshotContentDigest(content).digest;
const head = signed({
  schema: "omni.foundation.snapshot-head.v1", contract_version: "1.0", scope: SCOPE, snapshot_id: "snap-example",
  identity_revision: "1", identity_epoch: "1", policy_revision: "1", policy_head_revision: "1", policy_dependencies: dependencies,
  policy_composition_digest: policyBundle.composition_digest, trust_revision: "1", registration_revision: "1",
  registration_snapshot_digest: registration.snapshot_digest, revocation_cursor: page.next_cursor,
  manifest_set_digest: policyBundle.manifest_set_digest, snapshot_digest: snapshotDigest,
}, "omni.foundation.snapshot-head.v1", "head_digest", "head_signatures", "omni-snapshot-head+jws", attestKey, "attest-key");
const request = {
  schema: "omni.foundation.attestation-request.v1", contract_version: "1.0", snapshot_id: "snap-example", workload_id: "wl-api",
  request_id: "req-example", nonce: b64(Uint8Array.from({ length: 16 }, (_, index) => index)), known_content_digest: snapshotDigest,
};
const attestation = signed({
  schema: "omni.foundation.policy-attestation.v1", contract_version: "1.0", attestation_id: "att-example", snapshot_id: "snap-example",
  scope: SCOPE, issued_at: ISSUED, not_before: ISSUED, valid_until: VALID_UNTIL, max_stale_ms: 300000, content_digest: snapshotDigest,
  component_digests: {
    policy_bundle_digest: policyBundle.content_digest, trust_bundle_digest: trustBundle.content_digest,
    identity_snapshot_digest: identity.content_digest, registration_snapshot_digest: registration.snapshot_digest,
    revocation_page_digest: page.page_digest,
  },
  head, request_id: request.request_id, workload_id: "wl-api", nonce: request.nonce,
  request_digest: attestationRequestDigest(request).digest,
}, "omni.foundation.policy-attestation.v1", "attestation_digest", "signatures", "omni-policy-attestation+jws", attestKey, "attest-key", { attestation_id: "att-example" });

const ready = loadSnapshot({
  snapshotHead: head, snapshotContent: content, policyAttestation: attestation, attestationRequest: request,
  persistedState: {
    highest_policy_revision: null, highest_policy_head_revision: null, highest_identity_revision: null, highest_identity_epoch: null,
    highest_trust_revision: null, highest_registration_revision: null, highest_revocation_cursor: null, highest_revocation_digest: null,
  },
  trustBundle, effectiveNow: NOW, process: { restarted: false, monotonic_anchor: true },
});
console.log(JSON.stringify({
  contract_version: "1.0",
  trust_bundle: validateTrustBundle(trustBundle, { effectiveNow: NOW }).digest,
  bootstrap_pin: validateBootstrapPin(pin, { trustBundle, effectiveNow: NOW }).verifiedKid,
  org_unit: matchOrgUnit(identity, { membershipId: "m-1", orgUnitIds: ["ou-eng"], tenantId: "acme", effectiveNow: NOW }).digest,
  revocation_cursor: applyRevocationPage(page, { highestCursor: null, highestDigest: null, trustBundle, effectiveNow: NOW }).nextCursor,
  snapshot_digest: snapshotDigest,
  head: validateSnapshotHead(head, { snapshotContent: content, trustBundle, effectiveNow: NOW }).digest,
  attestation: validatePolicyAttestation(attestation, { attestationRequest: request, snapshotContent: content, trustBundle, effectiveNow: NOW }).verifiedKid,
  ready: ready.digest,
  UNCOVERED: [
    "real bootstrap / fresh online attestation, production KMS and root protection",
    "Fence (S07), HTTP/Event/Audit/Usage (S08), production NonceStore/ReplayStore persistence",
    "PolicyBundle semantics (S05) and workload descriptor JWS verification (S01)",
  ],
}, null, 2));
