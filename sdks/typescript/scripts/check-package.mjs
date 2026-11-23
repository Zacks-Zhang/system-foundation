#!/usr/bin/env node

import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import {
  mkdir,
  mkdtemp,
  readFile,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { promisify } from "node:util";

const execute = promisify(execFile);
const packageRoot = fileURLToPath(new URL("../", import.meta.url));
const productionFiles = [
  "README.md",
  "dist/_generated/index.d.ts",
  "dist/_generated/index.js",
  "dist/errors.d.ts",
  "dist/errors.js",
  "dist/index.d.ts",
  "dist/index.js",
  "dist/json.d.ts",
  "dist/json.js",
  "dist/jws.d.ts",
  "dist/jws.js",
  "dist/manifest.d.ts",
  "dist/manifest.js",
  "dist/raw.d.ts",
  "dist/raw.js",
  "dist/semantics.d.ts",
  "dist/semantics.js",
  "package.json",
].sort();

const golden = {
  contract_version: "1.0",
  manifest_digest: `sha256:${"1".repeat(64)}`,
  registration_revision: "1",
  schema: "omni.foundation.workload-registration-descriptor.v1",
  workload_id: "wl_example",
  workload_key_thumbprint: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
};
const privateJwk = {
  crv: "Ed25519",
  d: "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A",
  kty: "OKP",
  x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
};
const publicJwk = { crv: privateJwk.crv, kty: privateJwk.kty, x: privateJwk.x };
const goldenJws = "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ";

export async function checkPackage() {
  const temporary = await mkdtemp(path.join(tmpdir(), "foundation-ts-package-"));
  try {
    const manifestDocument = JSON.parse(await readFile(
      path.resolve(packageRoot, "../../contract/generated/vectors/manifest.json"),
      "utf8",
    ));
    assert.equal(manifestDocument.vectors.length, 103);
    const packDirectory = path.join(temporary, "pack");
    const extractDirectory = path.join(temporary, "extract");
    const installDirectory = path.join(temporary, "install");
    await Promise.all([
      mkdir(packDirectory, { recursive: true }),
      mkdir(extractDirectory, { recursive: true }),
      mkdir(installDirectory, { recursive: true }),
    ]);

    const { stdout: packOutput } = await execute("npm", [
      "pack",
      packageRoot,
      "--ignore-scripts",
      "--json",
      "--pack-destination",
      packDirectory,
    ], { cwd: temporary, maxBuffer: 4 * 1024 * 1024 });
    const packResult = JSON.parse(packOutput);
    assert.equal(Array.isArray(packResult), true);
    assert.equal(packResult.length, 1);
    const tarball = path.join(packDirectory, packResult[0].filename);
    const actualFiles = packResult[0].files.map((entry) => entry.path).sort();
    assert.deepEqual(actualFiles, productionFiles, "npm tarball must exactly match the production allowlist");

    await execute("tar", ["-xzf", tarball, "-C", extractDirectory]);
    const extractedPackage = path.join(extractDirectory, "package");
    for (const relative of actualFiles) {
      if (!/\.(?:js|d\.ts)$/.test(relative)) continue;
      const contents = await readFile(path.join(extractedPackage, relative), "utf8");
      assert.doesNotMatch(contents, /contract\/generated|test_only|foundation-contract generate|dist\/conformance/);
      assert.doesNotMatch(contents, /node:(?:fs|child_process|net|http|https)/);
      assert.doesNotMatch(contents, /nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A|foundation-registration-test-root/);
    }
    const packedManifest = JSON.parse(await readFile(path.join(extractedPackage, "package.json"), "utf8"));
    assert.equal(packedManifest.bin, undefined);
    assert.equal(Object.hasOwn(packedManifest.exports ?? {}, "./conformance"), false);
    for (const dependency of Object.keys(packedManifest.dependencies ?? {})) {
      assert.doesNotMatch(dependency, /foundation-contract|conformance/i);
    }

    await writeFile(path.join(installDirectory, "package.json"), JSON.stringify({
      private: true,
      type: "module",
    }));
    await execute("npm", [
      "install",
      "--ignore-scripts",
      "--no-audit",
      "--no-fund",
      "--package-lock=false",
      tarball,
    ], { cwd: installDirectory, maxBuffer: 4 * 1024 * 1024 });

    const consumerCheck = `
      import assert from "node:assert/strict";
      import { access, readFile } from "node:fs/promises";
      import path from "node:path";
      import {
        canonicalize,
        checkManifestSubmission,
        ContractError,
        deriveApprovalRequest,
        descriptorDigest,
        parseUrn,
        signWorkloadRegistrationDescriptor,
        validateEffectiveAction,
        validateDescriptor,
        validateManifest,
        validateManifestSet,
        validateNamespaceOwnership,
        validateUrn,
        verifyWorkloadRegistrationDescriptor,
      } from "@foundation/sdk-core";
      const golden = ${JSON.stringify(golden)};
      const privateKeyJwk = ${JSON.stringify(privateJwk)};
      const publicKeyJwk = ${JSON.stringify(publicJwk)};
      const canonical = canonicalize(golden);
      assert.equal(canonical.length, 308);
      assert.equal(Buffer.from(canonical).toString("hex"), ${JSON.stringify(Buffer.from(canonicalizeForEvidence(golden)).toString("hex"))});
      assert.equal(descriptorDigest(golden), "sha256:8f9c3bb64035388ae75df0ba9b1c8ff5a8663f4415bb709487495f35d30daeae");
      assert.deepEqual(validateDescriptor(golden), golden);
      const signed = signWorkloadRegistrationDescriptor(golden, {
        privateKeyJwk,
        kid: "foundation-registration-test-1",
        typ: "omni-workload-registration-descriptor+jws",
      });
      assert.deepEqual(signed.signatures, [${JSON.stringify(goldenJws)}]);
      const lookups = [];
      const trustView = {
        getWorkloadRegistrationKey(kid, context) {
          lookups.push(kid);
          assert.equal(context.issuer, "https://test-only.foundation.invalid/");
          assert.equal(context.effectiveNow.toISOString(), "2026-01-01T00:00:00.000Z");
          return publicKeyJwk;
        },
      };
      const verified = verifyWorkloadRegistrationDescriptor(signed, {
        trustView,
        issuer: "https://test-only.foundation.invalid/",
        effectiveNow: new Date("2026-01-01T00:00:00.000Z"),
      });
      assert.deepEqual(lookups, ["foundation-registration-test-1"]);
      assert.notEqual(lookups[0], golden.workload_key_thumbprint);
      assert.deepEqual(verified.verifiedKids, lookups);
      assert.equal(Buffer.from(verified.payload).toString("hex"), Buffer.from(canonical).toString("hex"));
      assert.equal(verified.descriptorDigest, signed.descriptor_digest);
      assert.deepEqual(verified.descriptor.signatures, signed.signatures);
      const manifestDocument = ${JSON.stringify(manifestDocument)};
      const manifestResults = [];
      for (const vector of manifestDocument.vectors) {
        const input = structuredClone(vector.input);
        const result = {
          vector_id: vector.vector_id,
          canonical_hex: null,
          digest: null,
          accepted: false,
          error_code: null,
          status: null,
          operation_digest: null,
          payload_digest: null,
        };
        try {
          if (vector.operation === "manifest_validate") {
            const validation = validateManifest(input.value, {
              registeredExtensionNamespaces: input.registered_extension_namespaces ?? [],
              namespaceOwnerships: input.namespace_ownerships ?? [],
              ...(Object.hasOwn(input, "effective_now") ? { effectiveNow: input.effective_now } : {}),
            });
            result.canonical_hex = Buffer.from(validation.canonical).toString("hex");
            result.digest = validation.digest;
          } else if (vector.operation === "manifest_submission") {
            result.status = checkManifestSubmission(input.value, input.existing).status;
          } else if (vector.operation === "manifest_set_validate") {
            const validation = validateManifestSet(input.value);
            result.canonical_hex = Buffer.from(validation.canonical).toString("hex");
            result.digest = validation.digest;
          } else if (vector.operation === "effective_action_validate") {
            const validation = validateEffectiveAction(input.value, {
              manifest: input.manifest,
              policyApprovalRequired: input.policy_approval_required,
              hookApprovalRequired: input.hook_approval_required,
              ...(input.approval_request_effective === undefined
                ? {}
                : { approvalRequestEffective: input.approval_request_effective }),
            });
            result.canonical_hex = Buffer.from(validation.canonical).toString("hex");
            result.digest = validation.digest;
          } else if (vector.operation === "approval_request_derive") {
            const derivation = deriveApprovalRequest({
              targetScopeDigest: input.target_scope_digest,
              approvalRequestAction: input.approval_request_action,
              approvalOperation: input.approval_operation,
              targetFieldProjection: input.target_field_projection,
              approvalRequestFieldProjection: input.approval_request_field_projection,
            });
            result.canonical_hex = Buffer.from(derivation.operationCanonical).toString("hex");
            result.digest = derivation.operationDigest;
            result.operation_digest = derivation.operationDigest;
            result.payload_digest = derivation.payloadDigest;
          } else if (vector.operation === "urn_validate") {
            validateUrn(input.kind, input.value);
          } else if (vector.operation === "namespace_validate") {
            validateNamespaceOwnership(input.ownership, {
              kind: input.kind,
              value: input.value,
              effectiveNow: input.effective_now,
            });
          } else {
            throw new ContractError("invalid_request", "unknown manifest operation");
          }
          result.accepted = true;
        } catch (error) {
          if (!(error instanceof ContractError)) throw error;
          result.error_code = error.error_code;
        }
        const expected = vector.expected;
        assert.equal(result.accepted, expected.accepted, vector.vector_id);
        assert.equal(result.error_code, expected.error_code, vector.vector_id);
        for (const field of ["canonical_hex", "digest", "status", "operation_digest", "payload_digest"]) {
          if (Object.hasOwn(expected, field)) assert.equal(result[field], expected[field], vector.vector_id + ":" + field);
        }
        if (!result.accepted) {
          for (const field of ["canonical_hex", "digest", "status", "operation_digest", "payload_digest"]) {
            assert.equal(result[field], null, vector.vector_id + ":" + field);
          }
        }
        manifestResults.push(result);
      }
      assert.equal(manifestResults.length, 103);
      assert.equal(new Set(manifestResults.map((item) => item.vector_id)).size, 103);
      const manifestAccepted = manifestResults.filter((item) => item.accepted).length;
      const manifestRejected = manifestResults.length - manifestAccepted;
      assert.equal(manifestAccepted, 27);
      assert.equal(manifestRejected, 76);
      assert.equal(parseUrn("urn:omni:action:acme.docs:read", "action").namespace, "acme.docs");
      const manifestPath = path.resolve("node_modules/@foundation/sdk-core/package.json");
      const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
      assert.equal(manifest.bin, undefined);
      assert.equal(Object.hasOwn(manifest.exports ?? {}, "./conformance"), false);
      await assert.rejects(access(path.resolve("node_modules/@foundation/sdk-core/dist/conformance.js")));
      await assert.rejects(access(path.resolve("node_modules/@foundation/sdk-core/dist/test-only-trust.js")));
      await assert.rejects(access(path.resolve("node_modules/@foundation/sdk-core/scripts/generate.mjs")));
      await assert.rejects(access(path.resolve("node_modules/@foundation/sdk-core/test")));
      await assert.rejects(access(path.resolve("node_modules/@foundation/sdk-core/contract")));
      await assert.rejects(import("@foundation/sdk-core/conformance"));
      console.log(JSON.stringify({
        status: "PASS",
        payloadBytes: canonical.length,
        descriptorDigest: verified.descriptorDigest,
        manifest: {
          vectors: manifestResults.length,
          accepted: manifestAccepted,
          rejected: manifestRejected,
          operation_counts: Object.fromEntries(
            [...new Set(manifestResults.map((_, index) => manifestDocument.vectors[index].operation))]
              .sort()
              .map((operation) => [operation, manifestDocument.vectors.filter((vector) => vector.operation === operation).length]),
          ),
        },
        signatureGolden: true,
        verifiedKids: verified.verifiedKids,
      }));
    `;
    const consumerPath = path.join(installDirectory, "isolated-consumer.mjs");
    await writeFile(consumerPath, consumerCheck, { encoding: "utf8", mode: 0o600 });
    const consumerCommand = [consumerPath];
    const { stdout: consumerOutput } = await execute(process.execPath, consumerCommand, {
      cwd: installDirectory,
      env: { ...process.env, NODE_PATH: "" },
      maxBuffer: 4 * 1024 * 1024,
    });
    const consumer = JSON.parse(consumerOutput);
    assert.equal(consumer.status, "PASS");

    return {
      filename: packResult[0].filename,
      files: actualFiles,
      fileCount: actualFiles.length,
      integrity: packResult[0].integrity,
      sha256: createHash("sha256").update(await readFile(tarball)).digest("hex"),
      size: packResult[0].size,
      consumerExecution: {
        mode: "file",
        filename: path.basename(consumerPath),
        argvBytes: Buffer.byteLength(consumerCommand.join("\0")),
      },
      isolatedConsumer: consumer,
    };
  } finally {
    await rm(temporary, { recursive: true, force: true });
  }
}

function canonicalizeForEvidence(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalizeForEvidence).join(",")}]`;
  return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalizeForEvidence(value[key])}`).join(",")}}`;
}

const invoked = process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
if (invoked) {
  checkPackage()
    .then((summary) => console.log(JSON.stringify(summary)))
    .catch((error) => {
      console.error(error instanceof Error ? error.stack : String(error));
      process.exitCode = 1;
    });
}
