import assert from "node:assert/strict";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { effectiveActionDigest, manifestDigest } from "@foundation/sdk-core";
import { publicKeyThumbprint } from "@foundation/sdk-node";

import {
  assertStateDir,
  buildVerifiedContextMaterial,
  loadBootstrapPinFile,
  loadClientSecretFile,
  loadEd25519PrivateKeyFile,
  loadManifestFile,
  loadPortalMaterialFile,
  loadProtectedFile,
} from "../../dist/keys.js";
import { makeTestManifest, makeTestMaterial } from "../support/harness.mjs";

function tempDir() {
  return mkdtempSync(path.join(os.tmpdir(), "portal-keys-"));
}

function writeJson(filePath, value, mode = 0o600) {
  writeFileSync(filePath, JSON.stringify(value), { encoding: "utf8", mode });
  chmodSync(filePath, mode);
}

test("protected files require regular 0600 files and reject symlinks", () => {
  const dir = tempDir();
  try {
    const good = path.join(dir, "value.txt");
    writeFileSync(good, "secret-value\n", { mode: 0o600 });
    chmodSync(good, 0o600);
    assert.equal(loadProtectedFile(good, "test file"), "secret-value\n");
    assert.equal(loadClientSecretFile(good), "secret-value");

    const groupReadable = path.join(dir, "readable.txt");
    writeFileSync(groupReadable, "secret-value\n", { mode: 0o600 });
    chmodSync(groupReadable, 0o640);
    assert.throws(() => loadProtectedFile(groupReadable, "test file"), /0600/);

    const link = path.join(dir, "link.txt");
    symlinkSync(good, link);
    assert.throws(() => loadProtectedFile(link, "test file"), /symbolic link|unavailable/);

    const placeholder = path.join(dir, "placeholder.txt");
    writeFileSync(placeholder, "change_me\n", { mode: 0o600 });
    chmodSync(placeholder, 0o600);
    assert.throws(() => loadClientSecretFile(placeholder), /placeholder/);

    const multiLine = path.join(dir, "multi.txt");
    writeFileSync(multiLine, "line1\nline2\n", { mode: 0o600 });
    chmodSync(multiLine, 0o600);
    assert.throws(() => loadClientSecretFile(multiLine), /single-line/);

    assert.throws(() => loadProtectedFile(dir, "test file"), /regular file/);
    assert.throws(() => loadProtectedFile(path.join(dir, "missing"), "test file"), /unavailable|symbolic link/);
    assert.throws(() => loadProtectedFile("relative/path", "test file"), /absolute/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("state directories must be 0700", () => {
  const dir = tempDir();
  try {
    const state = path.join(dir, "state");
    mkdirSync(state, { mode: 0o700 });
    chmodSync(state, 0o700);
    assertStateDir(state);
    chmodSync(state, 0o755);
    assert.throws(() => assertStateDir(state), /0700/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Ed25519 private key files are closed and self-consistent", async () => {
  const { generateKeyPairSync } = await import("node:crypto");
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const publicJwk = publicKey.export({ format: "jwk" });
  const privateJwk = privateKey.export({ format: "jwk" });
  const dir = tempDir();
  try {
    const keyFile = path.join(dir, "key.json");
    writeJson(keyFile, { kty: "OKP", crv: "Ed25519", x: publicJwk.x, d: privateJwk.d });
    const loaded = loadEd25519PrivateKeyFile(keyFile, "workload key file");
    assert.equal(loaded.publicJwk.x, publicJwk.x);
    assert.equal(loaded.thumbprint, publicKeyThumbprint({ kty: "OKP", crv: "Ed25519", x: publicJwk.x }));

    const extra = path.join(dir, "extra.json");
    writeJson(extra, { kty: "OKP", crv: "Ed25519", x: publicJwk.x, d: privateJwk.d, kid: "nope" });
    assert.throws(() => loadEd25519PrivateKeyFile(extra, "workload key file"), /exactly/);

    const mismatch = path.join(dir, "mismatch.json");
    const { publicKey: otherPublic } = generateKeyPairSync("ed25519");
    writeJson(mismatch, {
      kty: "OKP",
      crv: "Ed25519",
      x: otherPublic.export({ format: "jwk" }).x,
      d: privateJwk.d,
    });
    assert.throws(() => loadEd25519PrivateKeyFile(mismatch, "workload key file"), /public member|invalid|rejected/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("root pin files require the complete six-field mapping", async () => {
  const { generateKeyPairSync } = await import("node:crypto");
  const { publicKey } = generateKeyPairSync("ed25519");
  const publicJwk = publicKey.export({ format: "jwk" });
  const pin = {
    trust_domain: "portal-trust",
    root_id: "root-1",
    min_root_revision: "1",
    root_digest: "sha256:" + "a".repeat(64),
    public_key_jwk: { kty: "OKP", crv: "Ed25519", x: publicJwk.x },
    public_key_thumbprint: publicKeyThumbprint({ kty: "OKP", crv: "Ed25519", x: publicJwk.x }),
  };
  const dir = tempDir();
  try {
    const pinFile = path.join(dir, "pin.json");
    writeJson(pinFile, pin);
    const loaded = loadBootstrapPinFile(pinFile);
    assert.equal(loaded.trustDomain, "portal-trust");
    assert.equal(loaded.rootId, "root-1");

    const missing = { ...pin };
    delete missing.public_key_jwk;
    const missingFile = path.join(dir, "missing.json");
    writeJson(missingFile, missing);
    assert.throws(() => loadBootstrapPinFile(missingFile), /pin is invalid|six/);

    const extraFile = path.join(dir, "extra-pin.json");
    writeJson(extraFile, { ...pin, extra: "value" });
    assert.throws(() => loadBootstrapPinFile(extraFile), /pin is invalid|six/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("manifests are validated with configured module, workload, issuer and audience", () => {
  const dir = tempDir();
  try {
    const manifest = makeTestManifest();
    const manifestFile = path.join(dir, "view-manifest.json");
    writeJson(manifestFile, manifest);
    const loaded = loadManifestFile(manifestFile, {
      label: "View API manifest",
      expectedModuleId: "portal-view-api",
      expectedWorkloadId: "portal-view-api",
      expectedWorkloadIssuer: "https://workloads.foundation.test/portal-view-api",
      expectedAudience: "https://portal-bff-api.foundation.test",
    });
    assert.equal(loaded.manifestRevision, "1");
    assert.equal(loaded.workloadId, "portal-view-api");

    assert.throws(() => loadManifestFile(manifestFile, {
      label: "View API manifest",
      expectedModuleId: "portal-bff",
      expectedWorkloadId: "portal-view-api",
      expectedWorkloadIssuer: "https://workloads.foundation.test/portal-view-api",
    }), /module_id/);
    assert.throws(() => loadManifestFile(manifestFile, {
      label: "View API manifest",
      expectedModuleId: "portal-view-api",
      expectedWorkloadId: "other",
      expectedWorkloadIssuer: "https://workloads.foundation.test/portal-view-api",
    }), /workload_id/);
    assert.throws(() => loadManifestFile(manifestFile, {
      label: "View API manifest",
      expectedModuleId: "portal-view-api",
      expectedWorkloadId: "portal-view-api",
      expectedWorkloadIssuer: "https://workloads.foundation.test/other",
    }), /issuer/);
    assert.throws(() => loadManifestFile(manifestFile, {
      label: "View API manifest",
      expectedModuleId: "portal-view-api",
      expectedWorkloadId: "portal-view-api",
      expectedWorkloadIssuer: "https://workloads.foundation.test/portal-view-api",
      expectedAudience: "https://other.example.test",
    }), /default_audiences/);

    const tampered = structuredClone(manifest);
    tampered.module_version = "9.9.9";
    const tamperedFile = path.join(dir, "tampered-manifest.json");
    writeJson(tamperedFile, tampered);
    assert.throws(() => loadManifestFile(tamperedFile, {
      label: "View API manifest",
      expectedModuleId: "portal-view-api",
      expectedWorkloadId: "portal-view-api",
      expectedWorkloadIssuer: "https://workloads.foundation.test/portal-view-api",
    }), /manifest_digest|integrity/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("portal view material validates closed shape, LOCAL_READ, digests and trust revision", () => {
  const dir = tempDir();
  try {
    const material = makeTestMaterial();
    const materialFile = path.join(dir, "material.json");
    writeJson(materialFile, material);
    const loaded = loadPortalMaterialFile(materialFile, { expectedTrustRevision: "1" });
    assert.equal(loaded.trustRevision, "1");
    assert.equal(loaded.policyRevision, "1");
    assert.equal(loaded.effectiveAction.effective_category, "LOCAL_READ");
    assert.deepEqual(loaded.declaredFields, []);
    assert.throws(() => loadPortalMaterialFile(materialFile, { expectedTrustRevision: "2" }), /trust_revision/);

    const withMaterial = (mutator) => {
      const mutated = structuredClone(material);
      mutator(mutated);
      const file = path.join(dir, `mutated-${Math.random().toString(16).slice(2)}.json`);
      writeJson(file, mutated);
      return file;
    };
    const rejects = (label, mutator) => {
      const file = withMaterial(mutator);
      assert.throws(() => loadPortalMaterialFile(file), undefined, label);
    };

    rejects("extra top-level key", (value) => { value.extra = true; });
    rejects("manifest digest tamper", (value) => {
      value.manifest.manifest_version = "1.0.0";
      value.manifest.manifest_digest = "sha256:" + "f".repeat(64);
    });
    rejects("effective action digest tamper", (value) => {
      value.effective_action.action_descriptor_digest = "sha256:" + "e".repeat(64);
    });
    rejects("effective action manifest mismatch", (value) => {
      const body = { ...value.effective_action };
      delete body.action_descriptor_digest;
      body.manifest_digest = "sha256:" + "d".repeat(64);
      value.effective_action.action_descriptor_digest = effectiveActionDigest({ ...body, action_descriptor_digest: "sha256:" + "0".repeat(64) });
    });
    rejects("non-LOCAL_READ category", (value) => {
      const body = { ...value.effective_action };
      delete body.action_descriptor_digest;
      body.effective_category = "FRESH_SENSITIVE";
      value.effective_action = { ...body, action_descriptor_digest: effectiveActionDigest({ ...body, action_descriptor_digest: "sha256:" + "0".repeat(64) }) };
    });
    rejects("resource descriptor mismatch", (value) => {
      value.resource_descriptor.resource_type = "urn:omni:resource:foundation.portal:other";
    });
    rejects("undeclared field", (value) => {
      value.declared_fields = ["undeclared_field"];
    });
    rejects("missing manifest signature", (value) => {
      value.manifest.signatures = [];
      const body = { ...value.manifest };
      delete body.manifest_digest;
      delete body.signatures;
      value.manifest.manifest_digest = manifestDigest(body);
    });
    // A fresh manifest/effective-action pair with a changed resource type stays
    // internally consistent yet is rejected by the material schema.
    rejects("invalid declared field syntax", (value) => {
      value.declared_fields = ["Bad Field"];
    });

    const trustBundle = {
      schema: "omni.foundation.trust-bundle.v1",
      contract_version: "1.0",
      trust_domain: "portal-trust",
      trust_scope: "GLOBAL",
      tenant_id: null,
      trust_revision: "1",
      issued_at: "2026-12-31T00:00:00.000Z",
      not_before: "2026-12-31T00:00:00.000Z",
      valid_until: "2027-01-01T00:00:00.000Z",
      max_stale_ms: 300000,
      roots: [],
      root_rotation_proofs: [],
      keys: [],
      issuer_trusts: [],
    };
    const verified = buildVerifiedContextMaterial(loaded, trustBundle, {
      effectiveNow: new Date("2026-12-31T12:00:00.000Z"),
      expectedTrustRevision: "1",
    });
    assert.equal(verified.trustRevision, "1");
    assert.throws(
      () => buildVerifiedContextMaterial(loaded, { ...trustBundle, trust_revision: "2" }, {
        effectiveNow: new Date("2026-12-31T12:00:00.000Z"),
        expectedTrustRevision: "1",
      }),
      /trust_revision/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
