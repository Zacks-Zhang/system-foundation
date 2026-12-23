import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import test, { beforeEach } from "node:test";
import { fileURLToPath } from "node:url";
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils.js";

import {
  SNAPSHOT_OPERATIONS,
  applyRevocationPage,
  canonicalize,
  executeSnapshotOperation,
  loadSnapshot,
  matchOrgUnit,
  parseSnapshotTime,
  registrationCoverageDigest,
  snapshotContentDigest,
  trustRootDigest,
  validateBootstrapPin,
  validateIdentitySnapshot,
  validatePolicyAttestation,
  validateRegistrationSnapshot,
  validateRevocation,
  validateSnapshotHead,
  validateTrustBundle,
  verifyRootRotation,
} from "../dist/index.js";
import { runVector } from "../dist/conformance.js";
import { ORG_UNIT_RECORD_DOMAIN } from "../dist/snapshot.js";
import { assertContractError } from "./helpers.mjs";

const repositoryRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const document = JSON.parse(readFileSync(path.join(repositoryRoot, "contract/generated/vectors/snapshot.json"), "utf8"));
const vectors = new Map(document.vectors.map((vector) => [vector.vector_id, vector]));
const input = (id) => structuredClone(vectors.get(id).input);
const NOW = parseSnapshotTime("2026-12-10T00:04:00.000Z");
const SIGNED = new Set([
  "bootstrap_pin_validate", "identity_snapshot_validate", "policy_attestation_validate", "registration_snapshot_validate",
  "revocation_validate", "root_rotation_verify", "snapshot_head_validate", "trust_bundle_validate",
]);

// Snapshot loads validate PolicyBundle through the public policy dispatcher, whose
// aggregate deadline intentionally reads performance.now. Freeze that clock per test so
// semantic vectors do not depend on host scheduler latency.
beforeEach((context) => {
  context.mock.method(performance, "now", () => 0);
});

function run(id) {
  const vector = vectors.get(id);
  try {
    const material = executeSnapshotOperation(vector.operation, vector.input);
    const result = {
      accepted: true, error_code: null,
      canonical_hex: material.canonical === null ? null : Buffer.from(material.canonical).toString("hex"),
      digest: material.digest,
    };
    if (material.verifiedKid !== null) result.verified_kid = material.verifiedKid;
    if (material.nextCursor !== null) result.next_cursor = material.nextCursor;
    return result;
  } catch (error) {
    assert.ok(error && typeof error.error_code === "string");
    return { accepted: false, error_code: error.error_code };
  }
}

function rejects(id, code) {
  assert.deepEqual(run(id), { accepted: false, error_code: code }, id);
}

function accepts(id) {
  const expected = vectors.get(id).expected;
  const result = run(id);
  for (const [key, value] of Object.entries(expected)) assert.deepEqual(result[key], value, `${id}:${key}`);
}

test("the S06 vector inventory is closed and explicitly test-only", () => {
  assert.equal(document.source_id, "vectors.snapshot.v1");
  assert.equal(document.test_only, true);
  assert.equal(document.production_trust_bundle, "UNCOVERED");
  assert.equal(document.vectors.length, 98);
  assert.deepEqual(new Set(document.vectors.map((vector) => vector.operation)), new Set(SNAPSHOT_OPERATIONS));
  assert.equal(SNAPSHOT_OPERATIONS.size, 16);
});

for (const vector of document.vectors) {
  test(`snapshot vector ${vector.vector_id}`, () => {
    const expected = vector.expected;
    const result = run(vector.vector_id);
    assert.equal(result.accepted, expected.accepted);
    assert.equal(result.error_code, expected.error_code);
    if (expected.accepted) {
      for (const [key, value] of Object.entries(expected)) assert.deepEqual(result[key], value, key);
    } else {
      assert.deepEqual(Object.keys(result).sort(), ["accepted", "error_code"]);
    }
  });
}

test("the conformance probe emits the closed snapshot projections", () => {
  for (const vector of document.vectors) {
    const result = runVector(vector);
    const fields = ["accepted", "canonical_hex", "digest", "error_code", "vector_id"];
    if (SIGNED.has(vector.operation)) fields.push("verified_kid");
    if (vector.operation === "revocation_page_apply") fields.push("next_cursor");
    assert.deepEqual(Object.keys(result).sort(), fields.sort(), vector.vector_id);
    for (const [key, value] of Object.entries(vector.expected)) assert.deepEqual(result[key], value, vector.vector_id);
    if (!result.accepted) {
      for (const field of fields.filter((name) => !["accepted", "error_code", "vector_id"].includes(name))) {
        assert.equal(result[field], null, `${vector.vector_id}:${field}`);
      }
    }
  }
});

test("the snapshot example runs end to end", () => {
  const stdout = execFileSync(process.execPath, [path.join(repositoryRoot, "sdks/typescript/examples/snapshot.mjs")], { encoding: "utf8" });
  const report = JSON.parse(stdout);
  assert.equal(report.contract_version, "1.0");
  assert.equal(report.bootstrap_pin, "content-key");
  assert.equal(report.attestation, "attest-key");
  assert.equal(report.ready, report.head);
  assert.ok(Array.isArray(report.UNCOVERED) && report.UNCOVERED.length > 0);
});

// ---- brief failure paths through the public SDK API ---------------------------
test("digest-only, missing JWK, missing thumbprint and self-signed pins are rejected", () => {
  rejects("snapshot.bootstrap.reject.digest-only-pin", "invalid_request");
  rejects("snapshot.bootstrap.reject.missing-jwk", "invalid_request");
  rejects("snapshot.bootstrap.reject.missing-thumbprint", "invalid_request");
  rejects("snapshot.bootstrap.reject.self-signed-root", "unauthenticated");
  rejects("snapshot.bootstrap.reject.test-only-fixture-root", "unauthenticated");
  const pin = input("snapshot.bootstrap.accept.pinned-root");
  assertContractError(() => validateBootstrapPin({ ...pin.value, kind: "SHA256_DIGEST" }, { trustBundle: pin.trust_bundle, effectiveNow: NOW }), "invalid_request");
  assertContractError(() => trustRootDigest(input("snapshot.trust-root-digest.reject.digest-only-pin").value), "invalid_request");
});

test("root revision rollback is rejected", () => {
  rejects("snapshot.bootstrap.reject.root-revision-below-min", "revision_conflict");
  rejects("snapshot.root-rotation.reject.new-revision-regression", "integrity_error");
  const rotation = input("snapshot.root-rotation.accept.pinned-to-current");
  assertContractError(
    () => verifyRootRotation(input("snapshot.root-rotation.reject.new-revision-regression").value, {
      oldRootPublicJwk: rotation.old_root_public_jwk, newRootPublicJwk: rotation.new_root_public_jwk, effectiveNow: NOW,
    }),
    "integrity_error",
  );
});

test("a disabled org unit is never matched", () => {
  rejects("snapshot.org-unit.reject.disabled-org-unit", "forbidden");
  rejects("snapshot.org-unit.reject.cross-tenant", "forbidden");
  rejects("snapshot.org-unit.reject.disabled-membership", "forbidden");
  const orgUnit = input("snapshot.org-unit.accept.active-engineering");
  assertContractError(
    () => matchOrgUnit(orgUnit.value_ref ?? input("snapshot.identity.accept.current").value, {
      membershipId: "m-1", orgUnitIds: ["ou-acme-finance"], tenantId: "acme", effectiveNow: NOW,
    }),
    "forbidden",
  );
});

test("org-unit selector digest uses the registered domain", () => {
  assert.equal(ORG_UNIT_RECORD_DOMAIN, "omni.foundation.org-unit-record.v1");
  const orgUnit = input("snapshot.org-unit.accept.active-engineering");
  const result = matchOrgUnit(orgUnit.value_ref ?? input("snapshot.identity.accept.current").value, {
    membershipId: "m-1", orgUnitIds: ["ou-acme-eng"], tenantId: "acme", effectiveNow: NOW,
  });
  assert.equal(result.digest, vectors.get("snapshot.org-unit.accept.active-engineering").expected.digest);
});

test("revocation page uses inclusive start and empty-page cursor rules", () => {
  const nonGenesis = input("snapshot.revocation-page.accept.non-genesis");
  const nonGenesisResult = applyRevocationPage(nonGenesis.value, {
    highestCursor: nonGenesis.highest_cursor, highestDigest: nonGenesis.highest_digest,
    trustBundle: nonGenesis.trust_bundle, effectiveNow: NOW,
  });
  assert.equal(nonGenesisResult.nextCursor, "rev:caller:acme:portal:4");
  const empty = input("snapshot.revocation-page.accept.empty-page-at-local");
  const emptyResult = applyRevocationPage(empty.value, {
    highestCursor: empty.highest_cursor, highestDigest: empty.highest_digest,
    trustBundle: empty.trust_bundle, effectiveNow: NOW,
  });
  assert.equal(emptyResult.nextCursor, "rev:caller:acme:portal:2");
  rejects("snapshot.revocation-page.reject.previous-cursor-equals-from-cursor", "integrity_error");
  rejects("snapshot.revocation-page.reject.empty-page-next-cursor-mismatch", "integrity_error");
});

test("tombstones and coverage come from the registration snapshot, never from a truncated page", () => {
  rejects("snapshot.registration.reject.tombstone-missing-after-1000-revocations", "integrity_error");
  rejects("snapshot.registration.reject.coverage-missing-workload", "integrity_error");
  rejects("snapshot.revocation-page.reject.gap-flag", "revocation_gap");
  const registration = input("snapshot.registration.accept.complete-coverage");
  assertContractError(
    () => validateRegistrationSnapshot(input("snapshot.registration.reject.tombstone-missing-after-1000-revocations").value, {
      requestingWorkloadId: registration.requesting_workload_id, manifestDigests: registration.manifest_digests,
      viewArtifactDigests: registration.view_artifact_digests, trustBundle: registration.trust_bundle, effectiveNow: NOW,
      revocationPage: input("snapshot.revocation-page.reject.gap-flag").value,
    }),
    "integrity_error",
  );
});

test("the same snapshot revision cannot reuse an old attestation", () => {
  rejects("snapshot.attestation.reject.same-attestation-replayed", "snapshot_stale");
  rejects("snapshot.attestation.reject.issued-at-not-advancing", "snapshot_stale");
  rejects("snapshot.attestation.reject.fence-key-signature", "unauthenticated");
  rejects("snapshot.attestation.reject.request-id-mismatch", "context_mismatch");
  const fresh = input("snapshot.attestation.accept.fresh");
  assertContractError(
    () => validatePolicyAttestation(fresh.value, {
      attestationRequest: fresh.attestation_request, snapshotContent: fresh.snapshot_content, trustBundle: fresh.trust_bundle,
      effectiveNow: NOW, previousAttestation: fresh.value,
    }),
    "snapshot_stale",
  );
});

test("an offline restart is never ready and a warm-start gap blocks readiness", () => {
  rejects("snapshot.load.reject.offline-restart-without-anchor", "snapshot_stale");
  rejects("snapshot.load.reject.missing-monotonic-anchor", "snapshot_stale");
  rejects("snapshot.load.reject.warm-start-page-gap", "revocation_gap");
  rejects("snapshot.load.reject.attestation-binds-old-content", "context_mismatch");
  const online = input("snapshot.load.accept.online-refresh-after-restart");
  assertContractError(
    () => loadSnapshot({
      snapshotHead: online.snapshot_head, snapshotContent: online.snapshot_content, policyAttestation: online.policy_attestation,
      attestationRequest: online.attestation_request, persistedState: online.persisted_state, trustBundle: online.trust_bundle,
      effectiveNow: NOW, process: { restarted: true, monotonic_anchor: false },
    }),
    "snapshot_stale",
  );
});

test("trust, identity, head and page negative paths are enforced", () => {
  rejects("snapshot.trust-bundle.reject.unknown-kid", "unauthenticated");
  rejects("snapshot.trust-bundle.reject.key-usage-exceeds-root", "integrity_error");
  rejects("snapshot.trust-bundle.reject.valid-until-passed", "snapshot_stale");
  rejects("snapshot.identity.reject.membership-references-missing-org-unit", "integrity_error");
  rejects("snapshot.identity.reject.invalid-signature", "unauthenticated");
  rejects("snapshot.head.reject.persisted-head-higher", "snapshot_stale");
  rejects("snapshot.head.reject.composition-digest-mismatch", "integrity_error");
  rejects("snapshot.revocation-page.reject.same-sequence-different-digest", "integrity_error");
  rejects("snapshot.revocation-page.reject.empty-page-from-ahead", "cursor_stale");
  const trust = input("snapshot.trust-bundle.accept.current");
  assertContractError(() => validateTrustBundle(input("snapshot.trust-bundle.reject.valid-until-passed").value, { effectiveNow: NOW }), "snapshot_stale");
  // Far-future effective_now expires the snapshot window and its signing keys together.
  assert.throws(
    () => validateIdentitySnapshot(input("snapshot.identity.accept.current").value, { trustBundle: trust.value, effectiveNow: new Date("2027-01-01T00:00:00.000Z") }),
    (error) => error instanceof Error && (error.error_code === "snapshot_stale" || error.error_code === "unauthenticated"),
  );
  const sequenceGap = input("snapshot.revocation-page.reject.sequence-gap");
  assertContractError(
    () => applyRevocationPage(sequenceGap.value, {
      highestCursor: sequenceGap.highest_cursor, highestDigest: sequenceGap.highest_digest,
      trustBundle: trust.value, effectiveNow: NOW,
    }),
    "revocation_gap",
  );
  const head = input("snapshot.head.accept.bound-to-content");
  assertContractError(
    () => validateSnapshotHead(head.value, { snapshotContent: head.snapshot_content, trustBundle: head.trust_bundle, effectiveNow: NOW, persistedHead: input("snapshot.head.reject.persisted-head-higher").persisted_head }),
    "snapshot_stale",
  );
  const content = input("snapshot.snapshot-content.accept");
  assert.deepEqual(snapshotContentDigest(content.value).digest, vectors.get("snapshot.snapshot-content.accept").expected.digest);
});

test("coverage digests are order independent and reject duplicates", () => {
  const ordered = input("snapshot.registration-coverage.accept.order-independent");
  const base = input("snapshot.registration.accept.complete-coverage").value.coverage.required_subjects_digest;
  assert.equal(registrationCoverageDigest(ordered.value).digest, base);
  assertContractError(() => registrationCoverageDigest(input("snapshot.registration-coverage.reject.duplicate-subject").value), "invalid_request");
  assertContractError(() => registrationCoverageDigest(input("snapshot.registration-coverage.reject.missing-digest").value), "invalid_request");
});



test("S06 review regressions: B-01 load chain, B-03 revocation signatures, I-01 overlap digest", () => {
  for (const vectorId of [
    "snapshot.load.reject.external-trust-bundle-invalid",
    "snapshot.load.reject.external-trust-bundle-divergent",
    "snapshot.load.reject.snapshot-head-divergence",
    "snapshot.load.reject.policy-bundle-self-validation",
    "snapshot.load.reject.manifest-descriptor-digest-mismatch",
  ]) {
    rejects(vectorId, "integrity_error");
  }
  accepts("snapshot.load.accept.first-start-ready");
  const inputs = input("snapshot.load.accept.first-start-ready");
  inputs.trust_bundle = {
    ...inputs.trust_bundle, trust_domain: "evil-domain",
    content_digest: "sha256:" + "0".repeat(64), trust_revision: "999",
  };
  assert.throws(
    () => executeSnapshotOperation("snapshot_load", inputs),
    (error) => error instanceof Error && error.error_code === "integrity_error",
  );
  rejects("snapshot.revocation.reject.tampered-signature", "unauthenticated");
  assert.equal(run("snapshot.revocation.accept.manifest").verified_kid, "revoke-key-1");
  rejects("snapshot.revocation-page.reject.overlap-highest-digest-mismatch", "integrity_error");
});

// e47: fixed TEST ONLY keys from vectors.snapshot.v1; never production material.
const E47_CONTENT_SEED = Buffer.from("czA2LWNvbnRlbnQta2V5LTAwMDAwMDAwMDAwMDAwMDM", "base64url");
const E47_ATTEST_SEED = Buffer.from("czA2LWF0dGVzdC1rZXktMDAwMDAwMDAwMDAwMDAwMDQ", "base64url");
const E47_POLICY_DOMAIN = "omni.foundation.policy-bundle.v1";
const E47_POLICY_TYP = "omni-policy-bundle+jws";

function e47Base64(bytes) {
  return Buffer.from(bytes).toString("base64url");
}

function e47Digest(domain, value) {
  const domainBytes = utf8ToBytes(domain);
  const valueBytes = canonicalize(value);
  const input = new Uint8Array(domainBytes.length + 1 + valueBytes.length);
  input.set(domainBytes);
  input[domainBytes.length] = 0;
  input.set(valueBytes, domainBytes.length + 1);
  return `sha256:${bytesToHex(sha256(input))}`;
}

function e47Sign(seed, kid, typ, domain, payload, extra = {}) {
  const header = {
    alg: "EdDSA", kid, typ, contract_version: "1.0", digest_domain: domain, ...extra,
  };
  const headerSegment = e47Base64(canonicalize(header));
  const payloadSegment = e47Base64(payload);
  const signingInput = utf8ToBytes(`${headerSegment}.${payloadSegment}`);
  return `${headerSegment}.${payloadSegment}.${e47Base64(ed25519.sign(signingInput, seed))}`;
}

function e47PolicyBody(policy) {
  return Object.fromEntries(Object.entries(policy).filter(([key]) => !["content_digest", "content_signatures"].includes(key)));
}

function e47ResignPolicy(inputs, {
  seed = E47_CONTENT_SEED, kid = "content-key-1", typ = E47_POLICY_TYP,
} = {}) {
  const policy = inputs.snapshot_content.policy_bundle;
  const body = e47PolicyBody(policy);
  policy.content_digest = e47Digest(E47_POLICY_DOMAIN, body);
  policy.content_signatures = [e47Sign(seed, kid, typ, E47_POLICY_DOMAIN, canonicalize(body))];
}

function e47Rewrap(inputs, suffix) {
  const snapshotId = `snap-e47-${suffix}`;
  const attestationId = `att-e47-${suffix}`;
  inputs.snapshot_head.snapshot_id = snapshotId;
  inputs.attestation_request.snapshot_id = snapshotId;
  inputs.policy_attestation.snapshot_id = snapshotId;
  inputs.policy_attestation.attestation_id = attestationId;
  const content = inputs.snapshot_content;
  const contentDigest = e47Digest("omni.foundation.snapshot-content.v1", content);
  inputs.attestation_request.known_content_digest = contentDigest;
  const attestation = inputs.policy_attestation;
  attestation.component_digests.policy_bundle_digest = content.policy_bundle.content_digest;
  attestation.content_digest = contentDigest;
  const head = inputs.snapshot_head;
  head.snapshot_digest = contentDigest;
  const headBody = Object.fromEntries(Object.entries(head).filter(([key]) => !["head_digest", "head_signatures"].includes(key)));
  head.head_digest = e47Digest("omni.foundation.snapshot-head.v1", headBody);
  head.head_signatures = [
    e47Sign(E47_ATTEST_SEED, "attest-key-1", "omni-snapshot-head+jws", "omni.foundation.snapshot-head.v1", canonicalize(headBody)),
  ];
  attestation.request_digest = e47Digest("omni.foundation.attestation-request.v1", inputs.attestation_request);
  attestation.head = structuredClone(head);
  const attestationBody = Object.fromEntries(Object.entries(attestation).filter(([key]) => !["attestation_digest", "signatures"].includes(key)));
  attestation.attestation_digest = e47Digest("omni.foundation.policy-attestation.v1", attestationBody);
  attestation.signatures = [
    e47Sign(
      E47_ATTEST_SEED, "attest-key-1", "omni-policy-attestation+jws", "omni.foundation.policy-attestation.v1",
      canonicalize(attestationBody), { attestation_id: attestationId },
    ),
  ];
}

function e47LoadResult(mutate, suffix) {
  const inputs = structuredClone(vectors.get("snapshot.load.accept.first-start-ready").input);
  mutate(inputs);
  e47Rewrap(inputs, suffix);
  try {
    loadSnapshot({
      snapshotHead: inputs.snapshot_head, snapshotContent: inputs.snapshot_content,
      policyAttestation: inputs.policy_attestation, attestationRequest: inputs.attestation_request,
      persistedState: inputs.persisted_state, trustBundle: inputs.trust_bundle,
      effectiveNow: NOW, process: inputs.process,
    });
  } catch (error) {
    assert.ok(error && typeof error.error_code === "string");
    return { accepted: false, error_code: error.error_code };
  }
  return { accepted: true, error_code: null };
}

function e47TamperPolicySignature(inputs) {
  const signatures = inputs.snapshot_content.policy_bundle.content_signatures;
  const signature = signatures[0];
  signatures[0] = signature.slice(0, -1) + (signature.endsWith("A") ? "B" : "A");
}

function e47WrongPurposePolicySignature(inputs) {
  e47ResignPolicy(inputs, { seed: E47_ATTEST_SEED, kid: "attest-key-1" });
}

function e47WrongKidPolicySignature(inputs) {
  e47ResignPolicy(inputs, { kid: "attest-key-1" });
}

function e47EmptyPolicySignatures(inputs) {
  inputs.snapshot_content.policy_bundle.content_signatures = [];
}

function e47MultiplePolicySignatures(inputs) {
  e47ResignPolicy(inputs);
  const policy = inputs.snapshot_content.policy_bundle;
  policy.content_signatures.unshift(e47Sign(
    E47_ATTEST_SEED, "attest-key-1", E47_POLICY_TYP, E47_POLICY_DOMAIN, canonicalize(e47PolicyBody(policy)),
  ));
}

function e47ExpiredPolicy(inputs, validUntil = "2026-12-10T00:03:00.000Z") {
  inputs.snapshot_content.policy_bundle.valid_until = validUntil;
  e47ResignPolicy(inputs);
}

function e47FuturePolicy(inputs) {
  inputs.snapshot_content.policy_bundle.not_before = "2026-12-10T00:05:00.000Z";
  e47ResignPolicy(inputs);
}

function e47PolicyStaleBudgetAtEquality(inputs) {
  inputs.snapshot_content.policy_bundle.max_stale_ms = 240000;
  e47ResignPolicy(inputs);
}

test("e47 B-01A snapshot load verifies PolicyBundle content signatures", () => {
  assert.deepEqual(e47LoadResult(e47TamperPolicySignature, "tampered"), { accepted: false, error_code: "unauthenticated" });
  assert.deepEqual(e47LoadResult(e47WrongPurposePolicySignature, "purpose"), { accepted: false, error_code: "unauthenticated" });
  assert.deepEqual(e47LoadResult(e47WrongKidPolicySignature, "kid"), { accepted: false, error_code: "unauthenticated" });
  assert.deepEqual(e47LoadResult(e47EmptyPolicySignatures, "empty"), { accepted: false, error_code: "invalid_request" });
  assert.deepEqual(e47LoadResult(e47MultiplePolicySignatures, "multi"), { accepted: true, error_code: null });
  assert.deepEqual(e47LoadResult(() => undefined, "valid"), { accepted: true, error_code: null });
});

test("e47 B-01B snapshot load enforces PolicyBundle window and stale budget", () => {
  assert.deepEqual(e47LoadResult(e47FuturePolicy, "future"), { accepted: false, error_code: "snapshot_stale" });
  assert.deepEqual(e47LoadResult(e47ExpiredPolicy, "expired"), { accepted: false, error_code: "snapshot_stale" });
  assert.deepEqual(e47LoadResult((inputs) => e47ExpiredPolicy(inputs, "2026-12-10T00:04:00.000Z"), "boundary"), {
    accepted: false, error_code: "snapshot_stale",
  });
  assert.deepEqual(e47LoadResult(e47PolicyStaleBudgetAtEquality, "age"), { accepted: false, error_code: "snapshot_stale" });
});

test("e47 I-01 gap page checks an overlapping digest before returning revocation_gap", () => {
  const gap = input("snapshot.revocation-page.reject.gap-flag");
  assertContractError(() => applyRevocationPage(gap.value, {
    highestCursor: "rev:caller:acme:portal:1", highestDigest: "sha256:" + "9".repeat(64),
    trustBundle: gap.trust_bundle, effectiveNow: NOW,
  }), "integrity_error");
  assertContractError(() => applyRevocationPage(gap.value, {
    highestCursor: "rev:caller:acme:portal:1", highestDigest: gap.value.entries[0].revocation_digest,
    trustBundle: gap.trust_bundle, effectiveNow: NOW,
  }), "revocation_gap");
});

function e47SetPolicyScope(inputs, scope) {
  const policy = inputs.snapshot_content.policy_bundle;
  const dependencies = structuredClone(policy.policy_dependencies);
  policy.scope = structuredClone(scope);
  if (scope.scope_type === "GLOBAL") dependencies.splice(1);
  else if (scope.scope_type === "TENANT") dependencies.splice(2);
  else dependencies[2].scope = structuredClone(scope);
  policy.policy_dependencies = dependencies;
  policy.rbac_input_digest = e47Digest(
    "omni.foundation.policy-rbac-inputs.v1",
    dependencies.map((dependency) => ({
      scope: dependency.scope, role_definitions: [], role_bindings: [],
    })),
  );
  policy.composition_digest = e47Digest("omni.foundation.policy-composition.v1", {
    scope: policy.scope,
    rbac_compiler_owner: policy.rbac_compiler_owner,
    rbac_compiler_revision: policy.rbac_compiler_revision,
    rbac_compiler_version: policy.rbac_compiler_version,
    policy_dependencies: dependencies,
  });
  inputs.snapshot_head.policy_dependencies = structuredClone(dependencies);
  inputs.snapshot_head.policy_composition_digest = policy.composition_digest;
  e47ResignPolicy(inputs);
}

for (const [suffix, scope] of [
  ["tenant", { scope_type: "TENANT", tenant_id: "acme", caller_id: null, scope_key: "tenant:acme" }],
  ["global", { scope_type: "GLOBAL", tenant_id: null, caller_id: null, scope_key: "global" }],
  ["caller", { scope_type: "CALLER", tenant_id: "acme", caller_id: "admin", scope_key: "caller:acme:admin" }],
]) {
  test(`e47 B-01C snapshot load rejects cross-scope PolicyBundle (${suffix})`, () => {
    assert.deepEqual(e47LoadResult((inputs) => e47SetPolicyScope(inputs, scope), suffix), {
      accepted: false, error_code: "integrity_error",
    });
  });
}

test("e47 B-01C snapshot load keeps matching PolicyBundle scope accepted", () => {
  assert.deepEqual(e47LoadResult(() => undefined, "same-scope"), { accepted: true, error_code: null });
});

const E48_INVALID_SCOPE = {
  scope_type: "CALLER", tenant_id: "acme", caller_id: "portal", scope_key: "global",
};
const E48_TRUST_DOMAIN = "omni.foundation.trust-bundle.v1";
const E48_IDENTITY_DOMAIN = "omni.foundation.identity-snapshot.v1";
const E48_REVOCATION_DOMAIN = "omni.foundation.revocation.v1";
const E48_PAGE_DOMAIN = "omni.foundation.revocation-page.v1";
const E48_REGISTRATION_DOMAIN = "omni.foundation.registration-snapshot.v1";

function e48Resign(value, {
  domain, digestField, signatureField, typ,
  seed = E47_CONTENT_SEED, kid = "content-key-1", extra = {},
}) {
  const body = Object.fromEntries(Object.entries(value).filter(([key]) => ![digestField, signatureField].includes(key)));
  value[digestField] = e47Digest(domain, body);
  value[signatureField] = [e47Sign(seed, kid, typ, domain, canonicalize(body), extra)];
}

function e48RewrappedInputs(mutate, suffix) {
  const inputs = structuredClone(vectors.get("snapshot.load.accept.first-start-ready").input);
  mutate(inputs);
  e47Rewrap(inputs, suffix);
  return inputs;
}

function e48RefreshPolicyDigests(inputs) {
  const policy = inputs.snapshot_content.policy_bundle;
  const dependencies = policy.policy_dependencies;
  policy.rbac_input_digest = e47Digest(
    "omni.foundation.policy-rbac-inputs.v1",
    dependencies.map((dependency) => ({
      scope: dependency.scope, role_definitions: [], role_bindings: [],
    })),
  );
  policy.composition_digest = e47Digest("omni.foundation.policy-composition.v1", {
    scope: policy.scope,
    rbac_compiler_owner: policy.rbac_compiler_owner,
    rbac_compiler_revision: policy.rbac_compiler_revision,
    rbac_compiler_version: policy.rbac_compiler_version,
    policy_dependencies: dependencies,
  });
  inputs.snapshot_head.policy_dependencies = structuredClone(dependencies);
  inputs.snapshot_head.policy_composition_digest = policy.composition_digest;
  e47ResignPolicy(inputs);
}

function e48InvalidScopeContent(inputs) {
  const content = inputs.snapshot_content;
  e47SetPolicyScope(inputs, E48_INVALID_SCOPE);
  const identity = content.identity_snapshot;
  identity.scope = structuredClone(E48_INVALID_SCOPE);
  e48Resign(identity, {
    domain: E48_IDENTITY_DOMAIN, digestField: "content_digest", signatureField: "content_signatures",
    typ: "omni-identity-snapshot+jws",
  });
  const registration = content.registration_snapshot;
  registration.scope = structuredClone(E48_INVALID_SCOPE);
  e48Resign(registration, {
    domain: E48_REGISTRATION_DOMAIN, digestField: "snapshot_digest", signatureField: "signatures",
    typ: "omni-registration-snapshot+jws", seed: E47_ATTEST_SEED, kid: "attest-key-1",
  });
  const page = content.revocation_page;
  for (const entry of page.entries) {
    entry.scope = structuredClone(E48_INVALID_SCOPE);
    e48Resign(entry, {
      domain: E48_REVOCATION_DOMAIN, digestField: "revocation_digest", signatureField: "signatures",
      typ: "omni-revocation+jws",
    });
  }
  page.scope = structuredClone(E48_INVALID_SCOPE);
  e48Resign(page, {
    domain: E48_PAGE_DOMAIN, digestField: "page_digest", signatureField: "signatures",
    typ: "omni-revocation-page+jws",
  });
  inputs.snapshot_head.scope = structuredClone(E48_INVALID_SCOPE);
  inputs.policy_attestation.scope = structuredClone(E48_INVALID_SCOPE);
}

function e48InvalidDependencyScope(inputs) {
  inputs.snapshot_content.policy_bundle.policy_dependencies[0].scope = structuredClone(E48_INVALID_SCOPE);
  e48RefreshPolicyDigests(inputs);
}

function e48Load(inputs) {
  return loadSnapshot({
    snapshotHead: inputs.snapshot_head, snapshotContent: inputs.snapshot_content,
    policyAttestation: inputs.policy_attestation, attestationRequest: inputs.attestation_request,
    persistedState: inputs.persisted_state, trustBundle: inputs.trust_bundle,
    effectiveNow: NOW, process: inputs.process,
  });
}

test("e48 B01 warm load rejects a persisted revocation cursor regression", () => {
  const inputs = input("snapshot.load.accept.online-refresh-after-restart");
  inputs.persisted_state.highest_revocation_cursor = "rev:caller:acme:portal:5";
  assertContractError(() => e48Load(inputs), "snapshot_stale");
  accepts("snapshot.load.accept.online-refresh-after-restart");
});

test("e48 I01 rotation proof binds the new root revision", () => {
  const trust = input("snapshot.trust-bundle.accept.current");
  const bundle = structuredClone(trust.value);
  bundle.roots.find((root) => root.root_id === "root-current").root_revision = "9";
  e48Resign(bundle, {
    domain: E48_TRUST_DOMAIN, digestField: "content_digest", signatureField: "content_signatures",
    typ: "omni-trust-bundle+jws",
  });
  assertContractError(() => validateTrustBundle(bundle, { effectiveNow: NOW }), "integrity_error");
  accepts("snapshot.trust-bundle.accept.current");
});

test("e48 I02 zero stale budget is rejected as snapshot_stale", () => {
  const trust = input("snapshot.trust-bundle.accept.current");
  const bundle = structuredClone(trust.value);
  bundle.max_stale_ms = 0;
  e48Resign(bundle, {
    domain: E48_TRUST_DOMAIN, digestField: "content_digest", signatureField: "content_signatures",
    typ: "omni-trust-bundle+jws",
  });
  assertContractError(() => validateTrustBundle(bundle, { effectiveNow: NOW }), "snapshot_stale");
  const identityInput = input("snapshot.identity.accept.current");
  const identity = structuredClone(identityInput.value);
  identity.max_stale_ms = 0;
  e48Resign(identity, {
    domain: E48_IDENTITY_DOMAIN, digestField: "content_digest", signatureField: "content_signatures",
    typ: "omni-identity-snapshot+jws",
  });
  assertContractError(() => validateIdentitySnapshot(identity, {
    trustBundle: identityInput.trust_bundle, effectiveNow: NOW,
  }), "snapshot_stale");
  for (const invalidBudget of [-1, 1.5]) {
    const invalidBundle = structuredClone(trust.value);
    invalidBundle.max_stale_ms = invalidBudget;
    e48Resign(invalidBundle, {
      domain: E48_TRUST_DOMAIN, digestField: "content_digest", signatureField: "content_signatures",
      typ: "omni-trust-bundle+jws",
    });
    assertContractError(() => validateTrustBundle(invalidBundle, { effectiveNow: NOW }), "invalid_request");
    const invalidIdentity = structuredClone(identityInput.value);
    invalidIdentity.max_stale_ms = invalidBudget;
    e48Resign(invalidIdentity, {
      domain: E48_IDENTITY_DOMAIN, digestField: "content_digest", signatureField: "content_signatures",
      typ: "omni-identity-snapshot+jws",
    });
    assertContractError(() => validateIdentitySnapshot(invalidIdentity, {
      trustBundle: identityInput.trust_bundle, effectiveNow: NOW,
    }), "invalid_request");
  }
});

test("e48 I03 malformed SnapshotContent fails as invalid_request", () => {
  const malformed = Object.fromEntries([
    "policy_bundle", "trust_bundle", "identity_snapshot", "registration_snapshot", "revocation_page",
  ].map((field) => [field, {}]));
  assertContractError(() => snapshotContentDigest(malformed), "invalid_request");
  const head = input("snapshot.head.accept.bound-to-content");
  assertContractError(() => validateSnapshotHead(head.value, {
    snapshotContent: malformed, trustBundle: head.trust_bundle, effectiveNow: NOW,
  }), "invalid_request");
});

test("e48 I04 snapshot entrypoints reject semantically invalid PolicyScopes", () => {
  const identityInput = input("snapshot.identity.accept.current");
  const identity = structuredClone(identityInput.value);
  identity.scope = structuredClone(E48_INVALID_SCOPE);
  e48Resign(identity, {
    domain: E48_IDENTITY_DOMAIN, digestField: "content_digest", signatureField: "content_signatures",
    typ: "omni-identity-snapshot+jws",
  });
  assertContractError(() => validateIdentitySnapshot(identity, {
    trustBundle: identityInput.trust_bundle, effectiveNow: NOW,
  }), "invalid_request");
  assertContractError(() => matchOrgUnit(identity, {
    membershipId: "m-1", orgUnitIds: ["ou-acme-eng"], tenantId: "acme", effectiveNow: NOW,
  }), "invalid_request");

  const revocationInput = input("snapshot.revocation.accept.manifest");
  const revocation = structuredClone(revocationInput.value);
  revocation.scope = structuredClone(E48_INVALID_SCOPE);
  e48Resign(revocation, {
    domain: E48_REVOCATION_DOMAIN, digestField: "revocation_digest", signatureField: "signatures",
    typ: "omni-revocation+jws",
  });
  assertContractError(() => validateRevocation(revocation, {
    expectedScope: E48_INVALID_SCOPE, trustBundle: revocationInput.trust_bundle, effectiveNow: NOW,
  }), "invalid_request");

  const pageInput = input("snapshot.revocation-page.accept.continuous-from-genesis");
  const page = structuredClone(pageInput.value);
  for (const entry of page.entries) {
    entry.scope = structuredClone(E48_INVALID_SCOPE);
    e48Resign(entry, {
      domain: E48_REVOCATION_DOMAIN, digestField: "revocation_digest", signatureField: "signatures",
      typ: "omni-revocation+jws",
    });
  }
  page.scope = structuredClone(E48_INVALID_SCOPE);
  e48Resign(page, {
    domain: E48_PAGE_DOMAIN, digestField: "page_digest", signatureField: "signatures",
    typ: "omni-revocation-page+jws",
  });
  assertContractError(() => applyRevocationPage(page, {
    highestCursor: null, highestDigest: null, trustBundle: pageInput.trust_bundle, effectiveNow: NOW,
  }), "invalid_request");

  const registrationInput = input("snapshot.registration.accept.complete-coverage");
  const registration = structuredClone(registrationInput.value);
  registration.scope = structuredClone(E48_INVALID_SCOPE);
  e48Resign(registration, {
    domain: E48_REGISTRATION_DOMAIN, digestField: "snapshot_digest", signatureField: "signatures",
    typ: "omni-registration-snapshot+jws", seed: E47_ATTEST_SEED, kid: "attest-key-1",
  });
  assertContractError(() => validateRegistrationSnapshot(registration, {
    requestingWorkloadId: registrationInput.requesting_workload_id,
    manifestDigests: registrationInput.manifest_digests,
    viewArtifactDigests: registrationInput.view_artifact_digests,
    trustBundle: registrationInput.trust_bundle, effectiveNow: NOW,
    revocationPage: registrationInput.revocation_page,
  }), "invalid_request");

  const invalid = e48RewrappedInputs(e48InvalidScopeContent, "invalid-content-scope");
  assertContractError(() => snapshotContentDigest(invalid.snapshot_content), "invalid_request");
  assertContractError(() => validateSnapshotHead(invalid.snapshot_head, {
    snapshotContent: invalid.snapshot_content, trustBundle: invalid.trust_bundle, effectiveNow: NOW,
  }), "invalid_request");
  assertContractError(() => validatePolicyAttestation(invalid.policy_attestation, {
    attestationRequest: invalid.attestation_request, snapshotContent: invalid.snapshot_content,
    trustBundle: invalid.trust_bundle, effectiveNow: NOW,
  }), "invalid_request");

  const dependency = e48RewrappedInputs(e48InvalidDependencyScope, "invalid-dependency-scope");
  assertContractError(() => snapshotContentDigest(dependency.snapshot_content), "invalid_request");
  assertContractError(() => validateSnapshotHead(dependency.snapshot_head, {
    snapshotContent: dependency.snapshot_content, trustBundle: dependency.trust_bundle, effectiveNow: NOW,
  }), "invalid_request");
});

test("e48 I05 revocation effective_at uses the fixed 5000ms window", () => {
  const inputs = input("snapshot.revocation.accept.manifest");
  for (const [effectiveAt, accepted] of [
    ["2026-12-09T23:59:59.999Z", true],
    ["2026-12-10T00:00:00.000Z", true],
    ["2026-12-10T00:00:05.000Z", true],
    ["2026-12-10T00:00:05.001Z", false],
  ]) {
    const record = structuredClone(inputs.value);
    record.effective_at = effectiveAt;
    e48Resign(record, {
      domain: E48_REVOCATION_DOMAIN, digestField: "revocation_digest", signatureField: "signatures",
      typ: "omni-revocation+jws",
    });
    if (accepted) {
      const material = validateRevocation(record, {
        expectedScope: inputs.expected_scope, trustBundle: inputs.trust_bundle, effectiveNow: NOW,
      });
      assert.equal(material.verifiedKid, "content-key-1");
    } else {
      assertContractError(() => validateRevocation(record, {
        expectedScope: inputs.expected_scope, trustBundle: inputs.trust_bundle, effectiveNow: NOW,
      }), "integrity_error");
    }
  }
});

const E49_REVOKE_SEED = Buffer.from("czA2LXJldm9rZS1rZXktMDAwMDAwMDAwMDAwMDAwMDY", "base64url");

test("e49 F01 load rejects a shared CONTENT+ATTESTATION signing key", () => {
  const inputs = input("snapshot.load.accept.first-start-ready");
  const attestation = inputs.policy_attestation;
  e48Resign(attestation, {
    domain: "omni.foundation.policy-attestation.v1", digestField: "attestation_digest",
    signatureField: "signatures", typ: "omni-policy-attestation+jws",
    seed: E49_REVOKE_SEED, kid: "revoke-key-1", extra: { attestation_id: attestation.attestation_id },
  });
  assertContractError(() => e48Load(inputs), "unauthenticated");
  accepts("snapshot.load.accept.first-start-ready");
});

test("e49 F01 load rejects a shared ATTESTATION+FENCE_ATTESTATION signing key", () => {
  const inputs = input("snapshot.load.accept.first-start-ready");
  const bundle = structuredClone(inputs.trust_bundle);
  const key = bundle.keys.find((item) => item.kid === "attest-key-1");
  key.usages = ["ATTESTATION", "FENCE_ATTESTATION"];
  e48Resign(bundle, {
    domain: E48_TRUST_DOMAIN, digestField: "content_digest", signatureField: "content_signatures",
    typ: "omni-trust-bundle+jws",
  });
  inputs.trust_bundle = bundle;
  inputs.snapshot_content.trust_bundle = structuredClone(bundle);
  inputs.policy_attestation.component_digests.trust_bundle_digest = bundle.content_digest;
  e47Rewrap(inputs, "e49-f01-fence");
  assertContractError(() => e48Load(inputs), "unauthenticated");
  accepts("snapshot.load.accept.first-start-ready");
});


// e50 merge-review regressions: mutations below use fixed TEST ONLY vector keys.
const E50_HEAD_DOMAIN = "omni.foundation.snapshot-head.v1";

function e50Load(inputs) {
  return loadSnapshot({
    snapshotHead: inputs.snapshot_head, snapshotContent: inputs.snapshot_content,
    policyAttestation: inputs.policy_attestation, attestationRequest: inputs.attestation_request,
    persistedState: inputs.persisted_state, trustBundle: inputs.trust_bundle,
    effectiveNow: NOW, process: inputs.process,
  });
}

function e50RegistrationValidate(inputs, revocationPage = inputs.snapshot_content.revocation_page) {
  const content = inputs.snapshot_content;
  const registration = content.registration_snapshot;
  const manifestDigests = [...new Set(content.policy_bundle.effective_actions.map((action) => action.manifest_digest))].sort();
  const viewArtifactDigests = [...new Set(registration.entries
    .filter((entry) => entry.subject_type === "MANIFEST")
    .flatMap((entry) => entry.descriptor.microfrontends.map((view) => view.artifact_digest)))].sort();
  return validateRegistrationSnapshot(registration, {
    requestingWorkloadId: inputs.attestation_request.workload_id,
    manifestDigests, viewArtifactDigests, trustBundle: inputs.trust_bundle, effectiveNow: NOW, revocationPage,
  });
}

function e50SetRegistrationState(inputs, subjectType, state) {
  const registration = inputs.snapshot_content.registration_snapshot;
  const entry = registration.entries.find((item) => item.subject_type === subjectType);
  assert.ok(entry);
  entry.state = state;
  entry.revision = String(Number(entry.revision) + 1);
  registration.registration_revision = String(Number(registration.registration_revision) + 1);
  e48Resign(registration, {
    domain: E48_REGISTRATION_DOMAIN, digestField: "snapshot_digest", signatureField: "signatures",
    typ: "omni-registration-snapshot+jws", seed: E47_ATTEST_SEED, kid: "attest-key-1",
  });
  inputs.snapshot_head.registration_revision = registration.registration_revision;
  inputs.snapshot_head.registration_snapshot_digest = registration.snapshot_digest;
  inputs.policy_attestation.component_digests.registration_snapshot_digest = registration.snapshot_digest;
}

test("e50 B01 registration API subjects must be active", () => {
  for (const subjectType of ["WORKLOAD", "MANIFEST"]) {
    for (const state of ["REVOKED", "DISABLED"]) {
      const inputs = input("snapshot.load.accept.first-start-ready");
      e50SetRegistrationState(inputs, subjectType, state);
      assertContractError(() => e50RegistrationValidate(inputs), "integrity_error");
      e47Rewrap(inputs, `b01-${subjectType.toLowerCase()}-${state.toLowerCase()}`);
      assertContractError(() => e50Load(inputs), "integrity_error");
    }
  }
  accepts("snapshot.load.accept.first-start-ready");
});

test("e50 I01 org-unit selector binds the identity snapshot scope tenant", () => {
  const identity = structuredClone(input("snapshot.identity.accept.current").value_ref ?? input("snapshot.identity.accept.current").value);
  const unit = identity.org_units.find((item) => item.tenant_id === "acme" && item.org_unit_id === "ou-acme-eng");
  const foreign = structuredClone(unit);
  foreign.tenant_id = "other";
  identity.org_units.push(foreign);
  e48Resign(identity, {
    domain: E48_IDENTITY_DOMAIN, digestField: "content_digest", signatureField: "content_signatures",
    typ: "omni-identity-snapshot+jws",
  });
  const trust = input("snapshot.identity.accept.current").trust_bundle;
  validateIdentitySnapshot(identity, { trustBundle: trust, effectiveNow: NOW });
  assertContractError(() => matchOrgUnit(identity, {
    membershipId: "m-1", orgUnitIds: ["ou-acme-eng"], tenantId: "other", effectiveNow: NOW,
  }), "forbidden");
  const matched = matchOrgUnit(identity, {
    membershipId: "m-1", orgUnitIds: ["ou-acme-eng"], tenantId: "acme", effectiveNow: NOW,
  });
  assert.equal(matched.digest, e47Digest(ORG_UNIT_RECORD_DOMAIN, unit));
});

function e50WarmDigestInputs() {
  const inputs = input("snapshot.load.accept.online-refresh-after-restart");
  const page = inputs.snapshot_content.revocation_page;
  const entry = page.entries.find((item) => item.cursor === "rev:caller:acme:portal:2");
  const oldDigest = entry.revocation_digest;
  inputs.persisted_state.highest_revocation_digest = oldDigest;
  entry.reason_code = "SECURITY_INCIDENT";
  e48Resign(entry, {
    domain: E48_REVOCATION_DOMAIN, digestField: "revocation_digest", signatureField: "signatures",
    typ: "omni-revocation+jws",
  });
  e48Resign(page, {
    domain: E48_PAGE_DOMAIN, digestField: "page_digest", signatureField: "signatures",
    typ: "omni-revocation-page+jws",
  });
  inputs.policy_attestation.component_digests.revocation_page_digest = page.page_digest;
  e47Rewrap(inputs, "e50-warm-digest");
  assert.notEqual(entry.revocation_digest, oldDigest);
  return { inputs, oldDigest, newDigest: entry.revocation_digest };
}

test("e50 I02 warm start preserves the highest revocation digest", () => {
  const { inputs, oldDigest, newDigest } = e50WarmDigestInputs();
  assertContractError(() => e50Load(inputs), "integrity_error");
  const sameDigest = structuredClone(inputs);
  sameDigest.persisted_state.highest_revocation_digest = newDigest;
  assert.equal(e50Load(sameDigest).revocationCursor, "rev:caller:acme:portal:2");
  const missingDigest = structuredClone(inputs);
  missingDigest.persisted_state.highest_revocation_digest = null;
  assertContractError(() => e50Load(missingDigest), "integrity_error");
  const orphanDigest = input("snapshot.load.accept.first-start-ready");
  orphanDigest.persisted_state.highest_revocation_digest = oldDigest;
  assertContractError(() => e50Load(orphanDigest), "integrity_error");
  accepts("snapshot.load.accept.first-start-ready");
  accepts("snapshot.load.accept.online-refresh-after-restart");
});

function e50ResignAttestation(inputs, attestationId, issuedAt) {
  const attestation = inputs.policy_attestation;
  attestation.attestation_id = attestationId;
  attestation.issued_at = issuedAt;
  e48Resign(attestation, {
    domain: "omni.foundation.policy-attestation.v1", digestField: "attestation_digest", signatureField: "signatures",
    typ: "omni-policy-attestation+jws", seed: E47_ATTEST_SEED, kid: "attest-key-1",
    extra: { attestation_id: attestationId },
  });
}

test("e50 I03 snapshot_id is immutable for content and head bytes", () => {
  const first = input("snapshot.load.accept.first-start-ready");
  e47Rewrap(first, "e50-same-id");
  const second = input("snapshot.load.accept.first-start-ready");
  const identity = second.snapshot_content.identity_snapshot;
  identity.identity_revision = String(Number(identity.identity_revision) + 1);
  e48Resign(identity, {
    domain: E48_IDENTITY_DOMAIN, digestField: "content_digest", signatureField: "content_signatures",
    typ: "omni-identity-snapshot+jws",
  });
  second.snapshot_head.identity_revision = identity.identity_revision;
  second.policy_attestation.component_digests.identity_snapshot_digest = identity.content_digest;
  e47Rewrap(second, "e50-same-id");
  e50ResignAttestation(second, "att-e50-same-id-b", "2026-12-10T00:01:00.000Z");
  assertContractError(() => validatePolicyAttestation(second.policy_attestation, {
    attestationRequest: second.attestation_request, snapshotContent: second.snapshot_content,
    trustBundle: second.trust_bundle, effectiveNow: NOW, previousAttestation: first.policy_attestation,
  }), "integrity_error");

  const headChanged = structuredClone(first);
  headChanged.snapshot_head.policy_head_revision = "8";
  e48Resign(headChanged.snapshot_head, {
    domain: E50_HEAD_DOMAIN, digestField: "head_digest", signatureField: "head_signatures",
    typ: "omni-snapshot-head+jws", seed: E47_ATTEST_SEED, kid: "attest-key-1",
  });
  headChanged.policy_attestation.head = structuredClone(headChanged.snapshot_head);
  e50ResignAttestation(headChanged, "att-e50-same-id-head", "2026-12-10T00:01:00.000Z");
  assertContractError(() => validatePolicyAttestation(headChanged.policy_attestation, {
    attestationRequest: headChanged.attestation_request, snapshotContent: headChanged.snapshot_content,
    trustBundle: headChanged.trust_bundle, effectiveNow: NOW, previousAttestation: first.policy_attestation,
  }), "integrity_error");

  const fresh = input("snapshot.attestation.accept.fresh");
  const previous = structuredClone(fresh.value);
  previous.attestation_id = "att-0";
  previous.issued_at = "2026-12-09T23:59:59.000Z";
  previous.not_before = "2026-12-09T23:59:59.000Z";
  e48Resign(previous, {
    domain: "omni.foundation.policy-attestation.v1", digestField: "attestation_digest", signatureField: "signatures",
    typ: "omni-policy-attestation+jws", seed: E47_ATTEST_SEED, kid: "attest-key-1", extra: { attestation_id: "att-0" },
  });
  assert.doesNotThrow(() => validatePolicyAttestation(fresh.value, {
    attestationRequest: fresh.attestation_request, snapshotContent: fresh.snapshot_content,
    trustBundle: fresh.trust_bundle, effectiveNow: NOW, previousAttestation: previous,
  }));

  const newId = structuredClone(second);
  e47Rewrap(newId, "e50-new-id");
  e50ResignAttestation(newId, "att-e50-new-id", "2026-12-10T00:01:00.000Z");
  assert.doesNotThrow(() => validatePolicyAttestation(newId.policy_attestation, {
    attestationRequest: newId.attestation_request, snapshotContent: newId.snapshot_content,
    trustBundle: newId.trust_bundle, effectiveNow: NOW, previousAttestation: first.policy_attestation,
  }));
});

function e50AddWorkloadRevocation(inputs, suffix, { subjectDigest, subjectRevision }) {
  const page = inputs.snapshot_content.revocation_page;
  const entry = structuredClone(input("snapshot.revocation.accept.manifest").value);
  Object.assign(entry, {
    revocation_id: `rev-e50-${suffix}`, subject_type: "WORKLOAD", subject_id: "wl-api",
    subject_digest: subjectDigest, subject_revision: subjectRevision, subject_epoch: null,
    reason_code: "ADMIN_REVOKE", effective_at: "2026-12-10T00:00:00.000Z", recorded_at: "2026-12-10T00:00:00.000Z",
    cursor: "rev:caller:acme:portal:3", previous_cursor: page.next_cursor, scope: structuredClone(page.scope),
  });
  e48Resign(entry, {
    domain: E48_REVOCATION_DOMAIN, digestField: "revocation_digest", signatureField: "signatures",
    typ: "omni-revocation+jws",
  });
  page.entries.push(entry);
  page.next_cursor = entry.cursor;
  e48Resign(page, {
    domain: E48_PAGE_DOMAIN, digestField: "page_digest", signatureField: "signatures",
    typ: "omni-revocation-page+jws",
  });
  inputs.snapshot_head.revocation_cursor = page.next_cursor;
  inputs.policy_attestation.component_digests.revocation_page_digest = page.page_digest;
}

test("e50 I04 registration and revocation page bind subject identity", () => {
  const baseline = input("snapshot.load.accept.first-start-ready");
  const current = baseline.snapshot_content.registration_snapshot.entries.find((item) => item.subject_type === "WORKLOAD");
  const conflictDigest = `sha256:${"8".repeat(64)}`;
  assert.notEqual(conflictDigest, current.subject_digest);
  for (const [suffix, digest] of [["digest-conflict", conflictDigest], ["state-conflict", current.subject_digest]]) {
    const inputs = structuredClone(baseline);
    e50AddWorkloadRevocation(inputs, suffix, { subjectDigest: digest, subjectRevision: current.descriptor.registration_revision });
    assertContractError(() => e50RegistrationValidate(inputs), "integrity_error");
    e47Rewrap(inputs, `e50-i04-${suffix}`);
    assertContractError(() => e50Load(inputs), "integrity_error");
  }

  const historical = structuredClone(baseline);
  e50AddWorkloadRevocation(historical, "historical-revision", { subjectDigest: `sha256:${"7".repeat(64)}`, subjectRevision: "3" });
  assert.doesNotThrow(() => e50RegistrationValidate(historical));
  e47Rewrap(historical, "e50-i04-historical");
  assert.equal(e50Load(historical).revocationCursor, "rev:caller:acme:portal:3");
});

// e51 non-author findings: fixed TEST ONLY workload key and descriptor bindings.
const E51_WORKLOAD_SEED = Buffer.from("s06-workload-key-000000000000008", "utf8");
const E51_WORKLOAD_DOMAIN = "omni.foundation.workload-registration.v1";
const E51_WORKLOAD_TYP = "omni-workload-registration-descriptor+jws";
const E51_WORKLOAD_FIELDS = [
  "schema", "contract_version", "workload_id", "registration_revision",
  "manifest_digest", "workload_key_thumbprint",
];

function e51ResignWorkloadDescriptor(descriptor) {
  const preimage = Object.fromEntries(E51_WORKLOAD_FIELDS.map((field) => [field, descriptor[field]]));
  const digest = e47Digest(E51_WORKLOAD_DOMAIN, preimage);
  descriptor.descriptor_digest = digest;
  descriptor.signatures = [
    e47Sign(E51_WORKLOAD_SEED, "workload-key-1", E51_WORKLOAD_TYP, E51_WORKLOAD_DOMAIN, canonicalize(preimage)),
  ];
  return digest;
}

function e51BindWorkload(inputs, { descriptorDigest, workloadId, manifestDigest }) {
  const registration = inputs.snapshot_content.registration_snapshot;
  const workload = registration.entries.find((entry) => entry.subject_type === "WORKLOAD");
  const descriptor = workload.descriptor;
  if (descriptorDigest !== undefined) {
    descriptor.descriptor_digest = descriptorDigest;
  } else {
    if (workloadId !== undefined) descriptor.workload_id = workloadId;
    if (manifestDigest !== undefined) descriptor.manifest_digest = manifestDigest;
    workload.subject_digest = e51ResignWorkloadDescriptor(descriptor);
    const subjects = registration.entries.map((entry) => ({
      subject_type: entry.subject_type, subject_id: entry.subject_id, subject_digest: entry.subject_digest,
    }));
    subjects.sort((left, right) => Buffer.compare(Buffer.from(canonicalize(left)), Buffer.from(canonicalize(right))));
    registration.coverage.required_subjects_digest = e47Digest("omni.foundation.registration-coverage.v1", subjects);
  }
  e48Resign(registration, {
    domain: E48_REGISTRATION_DOMAIN, digestField: "snapshot_digest", signatureField: "signatures",
    typ: "omni-registration-snapshot+jws", seed: E47_ATTEST_SEED, kid: "attest-key-1",
  });
  inputs.snapshot_head.registration_snapshot_digest = registration.snapshot_digest;
  inputs.policy_attestation.component_digests.registration_snapshot_digest = registration.snapshot_digest;
}

function e51RegistrationOperation(inputs) {
  const operation = input("snapshot.registration.accept.complete-coverage");
  operation.value = structuredClone(inputs.snapshot_content.registration_snapshot);
  operation.trust_bundle = structuredClone(inputs.trust_bundle);
  operation.revocation_page = structuredClone(inputs.snapshot_content.revocation_page);
  return operation;
}

test("e51 B01 registration snapshot binds workload descriptor identity and coverage", () => {
  const cases = [
    ["descriptor_digest", { descriptorDigest: `sha256:${"9".repeat(64)}` }],
    ["workload_identity", { workloadId: "wl-other" }],
    ["manifest_coverage", { manifestDigest: `sha256:${"a".repeat(64)}` }],
  ];
  for (const [suffix, mutation] of cases) {
    const inputs = input("snapshot.load.accept.first-start-ready");
    e51BindWorkload(inputs, mutation);
    assertContractError(() => e50RegistrationValidate(inputs), "integrity_error");
    assertContractError(() => executeSnapshotOperation(
      "registration_snapshot_validate", e51RegistrationOperation(inputs),
    ), "integrity_error");
    e47Rewrap(inputs, `e51-b01-${suffix}`);
    assertContractError(() => e50Load(inputs), "integrity_error");
  }
  accepts("snapshot.load.accept.first-start-ready");
  accepts("snapshot.registration.accept.complete-coverage");
});

test("e51 I01 revocation page apply requires paired cursor and valid digest", () => {
  const inputs = input("snapshot.revocation-page.reject.overlap-highest-digest-mismatch");
  assertContractError(() => applyRevocationPage(inputs.value, {
    highestCursor: inputs.highest_cursor, highestDigest: null,
    trustBundle: inputs.trust_bundle, effectiveNow: NOW,
  }), "integrity_error");
  assertContractError(() => applyRevocationPage(inputs.value, {
    highestCursor: inputs.highest_cursor, trustBundle: inputs.trust_bundle, effectiveNow: NOW,
  }), "integrity_error");
  assertContractError(() => applyRevocationPage(inputs.value, {
    highestCursor: inputs.highest_cursor, highestDigest: 123,
    trustBundle: inputs.trust_bundle, effectiveNow: NOW,
  }), "integrity_error");
  assertContractError(() => applyRevocationPage(inputs.value, {
    highestCursor: null, highestDigest: inputs.highest_digest,
    trustBundle: inputs.trust_bundle, effectiveNow: NOW,
  }), "integrity_error");
  const explicitNull = structuredClone(inputs);
  explicitNull.highest_digest = null;
  assertContractError(() => executeSnapshotOperation("revocation_page_apply", explicitNull), "integrity_error");
  const missing = structuredClone(inputs);
  delete missing.highest_digest;
  assertContractError(() => executeSnapshotOperation("revocation_page_apply", missing), "invalid_request");
  const invalidType = structuredClone(inputs);
  invalidType.highest_digest = 123;
  assertContractError(() => executeSnapshotOperation("revocation_page_apply", invalidType), "integrity_error");
  accepts("snapshot.revocation-page.accept.idempotent-replay");
  rejects("snapshot.revocation-page.reject.overlap-highest-digest-mismatch", "integrity_error");
  rejects("snapshot.revocation-page.reject.gap-flag", "revocation_gap");
  rejects("snapshot.revocation-page.reject.empty-page-from-ahead", "cursor_stale");
});

test("e51 M01 reachable revocation errors are stable", () => {
  const page = structuredClone(vectors.get("snapshot.revocation-page.accept.continuous-from-genesis").input.value);
  const digest = page.entries[0].revocation_digest;
  assertContractError(() => applyRevocationPage(page, {
    highestCursor: "not-a-cursor", highestDigest: digest,
    trustBundle: vectors.get("snapshot.revocation-page.accept.continuous-from-genesis").input.trust_bundle,
    effectiveNow: NOW,
  }), "invalid_request");
  assertContractError(() => executeSnapshotOperation("revocation_page_apply", {
    value: page, highest_cursor: "not-a-cursor", highest_digest: digest,
    trust_bundle: vectors.get("snapshot.revocation-page.accept.continuous-from-genesis").input.trust_bundle,
    effective_now: "2026-12-10T00:04:00.000Z",
  }), "invalid_request");
  const inputs = input("snapshot.load.accept.online-refresh-after-restart");
  const emptyPage = structuredClone(input("snapshot.revocation-page.reject.empty-page-from-ahead").value);
  inputs.snapshot_content.revocation_page = emptyPage;
  inputs.snapshot_head.revocation_cursor = emptyPage.next_cursor;
  inputs.policy_attestation.component_digests.revocation_page_digest = emptyPage.page_digest;
  e47Rewrap(inputs, "e51-cursor-stale");
  assertContractError(() => e50Load(inputs), "cursor_stale");
});

test("e51 M02 registration snapshot validate rejects explicit null revocation_page", () => {
  const vector = vectors.get("snapshot.registration.accept.complete-coverage");
  const explicitNull = structuredClone(vector.input);
  explicitNull.revocation_page = null;
  assertContractError(() => validateRegistrationSnapshot(explicitNull.value, {
    requestingWorkloadId: explicitNull.requesting_workload_id,
    manifestDigests: explicitNull.manifest_digests,
    viewArtifactDigests: explicitNull.view_artifact_digests,
    trustBundle: explicitNull.trust_bundle,
    effectiveNow: NOW,
    revocationPage: null,
  }), "invalid_request");
  assertContractError(() => executeSnapshotOperation("registration_snapshot_validate", explicitNull), "invalid_request");
  const omitted = structuredClone(vector.input);
  delete omitted.revocation_page;
  const material = executeSnapshotOperation("registration_snapshot_validate", omitted);
  assert.equal(material.digest, vector.expected.digest);
  assert.equal(Buffer.from(material.canonical).toString("hex"), vector.expected.canonical_hex);
});

// e52 non-author finding I01: subject_type must select the descriptor variant.
function e52MismatchedManifestRegistration(inputs) {
  const registration = inputs.snapshot_content.registration_snapshot;
  const manifest = registration.entries.find((entry) => entry.subject_type === "MANIFEST");
  const workload = registration.entries.find((entry) => entry.subject_type === "WORKLOAD");
  const descriptor = structuredClone(workload.descriptor);
  const digest = e47Digest("omni.foundation.manifest.v1", Object.fromEntries(
    Object.entries(descriptor).filter(([key]) => !new Set(["manifest_digest", "signatures"]).has(key)),
  ));
  descriptor.manifest_digest = digest;
  manifest.descriptor = descriptor;
  manifest.subject_digest = digest;
  manifest.subject_id = "manifest-" + digest.slice(7);
  workload.descriptor.manifest_digest = digest;
  workload.subject_digest = e51ResignWorkloadDescriptor(workload.descriptor);
  const subjects = registration.entries.map((entry) => ({
    subject_type: entry.subject_type, subject_id: entry.subject_id, subject_digest: entry.subject_digest,
  }));
  subjects.sort((left, right) => Buffer.compare(Buffer.from(canonicalize(left)), Buffer.from(canonicalize(right))));
  registration.coverage.required_subjects_digest = e47Digest("omni.foundation.registration-coverage.v1", subjects);
  e48Resign(registration, {
    domain: E48_REGISTRATION_DOMAIN, digestField: "snapshot_digest", signatureField: "signatures",
    typ: "omni-registration-snapshot+jws", seed: E47_ATTEST_SEED, kid: "attest-key-1",
  });
  inputs.snapshot_head.registration_snapshot_digest = registration.snapshot_digest;
  inputs.policy_attestation.component_digests.registration_snapshot_digest = registration.snapshot_digest;
  return digest;
}

test("e52 I01 registration snapshot rejects a mismatched descriptor variant", () => {
  const inputs = input("snapshot.load.accept.first-start-ready");
  const digest = e52MismatchedManifestRegistration(inputs);
  const operation = e51RegistrationOperation(inputs);
  operation.manifest_digests = [digest];

  assertContractError(() => validateRegistrationSnapshot(operation.value, {
    requestingWorkloadId: operation.requesting_workload_id,
    manifestDigests: operation.manifest_digests,
    viewArtifactDigests: operation.view_artifact_digests,
    trustBundle: operation.trust_bundle,
    effectiveNow: NOW,
    revocationPage: operation.revocation_page,
  }), "integrity_error");
  assertContractError(() => executeSnapshotOperation("registration_snapshot_validate", operation), "integrity_error");

  e47Rewrap(inputs, "e52-i01");
  assertContractError(() => e50Load(inputs), "integrity_error");
  assertContractError(() => executeSnapshotOperation("snapshot_load", inputs), "integrity_error");
  accepts("snapshot.registration.accept.complete-coverage");
  accepts("snapshot.load.accept.first-start-ready");
});

test("F02 revocation subject_epoch is null outside session and delegation", () => {
  const manifestInput = input("snapshot.revocation.accept.manifest");
  const pageInput = input("snapshot.revocation-page.accept.continuous-from-genesis");
  const digestRecord = manifestInput.value;
  const plainRecord = pageInput.value.entries.find((entry) => entry.subject_type === "CLIENT_MAPPING");
  assert.ok(plainRecord);

  const resign = (record) => e48Resign(record, {
    domain: E48_REVOCATION_DOMAIN,
    digestField: "revocation_digest",
    signatureField: "signatures",
    typ: "omni-revocation+jws",
  });
  const assertInvalid = (record) => {
    assertContractError(() => validateRevocation(record, {
      expectedScope: manifestInput.expected_scope,
      trustBundle: manifestInput.trust_bundle,
      effectiveNow: NOW,
    }), "invalid_request");
    const dispatchInput = structuredClone(manifestInput);
    dispatchInput.value = record;
    assertContractError(() => executeSnapshotOperation("revocation_validate", dispatchInput), "invalid_request");
  };
  const assertValid = (record) => {
    assert.equal(validateRevocation(record, {
      expectedScope: manifestInput.expected_scope,
      trustBundle: manifestInput.trust_bundle,
      effectiveNow: NOW,
    }).verifiedKid, "content-key-1");
    const dispatchInput = structuredClone(manifestInput);
    dispatchInput.value = structuredClone(record);
    assert.equal(executeSnapshotOperation("revocation_validate", dispatchInput).verifiedKid, "content-key-1");
  };

  const unrelatedTypes = [
    "POLICY", "TRUST_ROOT", "SIGNING_KEY", "IDENTITY", "CLIENT_MAPPING",
    "APPROVAL_GRANT", "NAMESPACE", "MANIFEST", "WORKLOAD", "MICROFRONTEND",
  ];
  for (const subjectType of unrelatedTypes) {
    const record = structuredClone(["MANIFEST", "WORKLOAD", "MICROFRONTEND"].includes(subjectType)
      ? digestRecord : plainRecord);
    record.subject_type = subjectType;
    if (subjectType === "WORKLOAD") {
      record.subject_id = "workload-1";
    } else if (subjectType === "MICROFRONTEND") {
      record.subject_id = `view-${String(record.subject_digest).slice(7)}`;
    } else if (subjectType !== "MANIFEST") {
      record.subject_id = `${subjectType.toLowerCase().replaceAll("_", "-")}-1`;
      record.subject_digest = null;
      record.subject_revision = null;
    }
    record.subject_epoch = "9";
    resign(record);
    assertInvalid(record);
  }

  for (const [subjectType, subjectEpoch] of [
    ["SESSION", "9"], ["SESSION", null], ["DELEGATION", "9"], ["DELEGATION", null], ["POLICY", null],
  ]) {
    const record = structuredClone(plainRecord);
    record.subject_type = subjectType;
    record.subject_id = `${subjectType.toLowerCase()}-1`;
    record.subject_digest = null;
    record.subject_revision = null;
    record.subject_epoch = subjectEpoch;
    resign(record);
    assertValid(record);
  }
});

test("F02 revocation page apply rejects a resigned non-null unrelated subject_epoch", () => {
  const pageInput = input("snapshot.revocation-page.accept.continuous-from-genesis");
  const page = structuredClone(pageInput.value);
  const entry = page.entries.find((candidate) => candidate.subject_type === "CLIENT_MAPPING");
  assert.ok(entry);
  entry.subject_epoch = "9";
  e48Resign(entry, {
    domain: E48_REVOCATION_DOMAIN,
    digestField: "revocation_digest",
    signatureField: "signatures",
    typ: "omni-revocation+jws",
  });
  e48Resign(page, {
    domain: E48_PAGE_DOMAIN,
    digestField: "page_digest",
    signatureField: "signatures",
    typ: "omni-revocation-page+jws",
  });

  assertContractError(() => applyRevocationPage(page, {
    highestCursor: pageInput.highest_cursor,
    highestDigest: pageInput.highest_digest,
    trustBundle: pageInput.trust_bundle,
    effectiveNow: NOW,
  }), "invalid_request");
  const dispatchInput = structuredClone(pageInput);
  dispatchInput.value = page;
  assertContractError(() => executeSnapshotOperation("revocation_page_apply", dispatchInput), "invalid_request");
});
