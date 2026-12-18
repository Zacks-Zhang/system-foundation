import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  SNAPSHOT_OPERATIONS,
  applyRevocationPage,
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
  assert.equal(document.vectors.length, 94);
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
  assertContractError(
    () => applyRevocationPage(input("snapshot.revocation-page.reject.sequence-gap").value, {
      highestCursor: "rev:caller:acme:portal:1", highestDigest: null, trustBundle: trust.value, effectiveNow: NOW,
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

