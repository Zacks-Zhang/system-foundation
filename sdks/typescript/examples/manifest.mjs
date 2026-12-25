import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  canonicalize,
  checkManifestSubmission,
  deriveApprovalRequest,
  parseUrn,
  requiredEffectiveCategory,
  validateEffectiveAction,
  validateEventType,
  validateManifest,
  validateManifestSet,
  validateNamespaceOwnership,
  validateUrn,
} from "../dist/index.js";
import { runVectorDocument } from "../dist/conformance.js";
import { generatedCatalog } from "../dist/_generated/index.js";

const repositoryRoot = path.resolve(fileURLToPath(new URL("../../..", import.meta.url)));
const manifestOperations = new Set([
  "approval_request_derive",
  "effective_action_validate",
  "manifest_set_validate",
  "manifest_submission",
  "manifest_validate",
  "namespace_validate",
  "urn_validate",
]);

function digest(bytes) {
  return `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
}

function readManifestVectors(catalogPathname, vectorPathname) {
  const catalogBytes = readFileSync(catalogPathname);
  const catalog = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(catalogBytes));
  assert.deepEqual(catalog.machine_identity, generatedCatalog.machine_identity);
  assert.deepEqual(catalog.generation_profile, generatedCatalog.generation_profile);
  const vectorPath = path.resolve(vectorPathname);
  const matches = catalog.artifacts.filter(
    (artifact) => artifact.kind === "vectors"
      && typeof artifact.path === "string"
      && path.resolve(path.dirname(path.resolve(catalogPathname)), artifact.path) === vectorPath,
  );
  assert.equal(matches.length, 1, "Manifest vector must be a unique catalog artifact");
  const vectorBytes = readFileSync(vectorPath);
  assert.equal(matches[0].sha256, digest(vectorBytes));
  const document = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(vectorBytes));
  assert.deepEqual(document.machine_identity, generatedCatalog.machine_identity);
  assert.deepEqual(document.generation_profile, generatedCatalog.generation_profile);
  assert.equal(document.contract_version, generatedCatalog.contract_version);
  assert.equal(document.vector_version, generatedCatalog.vector_version);
  assert.equal(document.source_id, matches[0].source_id);
  assert.ok(Array.isArray(document.vectors));
  assert.ok(document.vectors.every((vector) => manifestOperations.has(vector.operation)));
  return document;
}

function parseProbeArguments(argv) {
  if (argv.length !== 4) throw new Error("usage: manifest.mjs --catalog <path> --vector <path>");
  const values = new Map();
  for (let index = 0; index < argv.length; index += 2) {
    const flag = argv[index];
    const value = argv[index + 1];
    if ((flag !== "--catalog" && flag !== "--vector") || value === undefined || values.has(flag)) {
      throw new Error("usage: manifest.mjs --catalog <path> --vector <path>");
    }
    values.set(flag, value);
  }
  const catalog = values.get("--catalog");
  const vector = values.get("--vector");
  if (catalog === undefined || vector === undefined) {
    throw new Error("usage: manifest.mjs --catalog <path> --vector <path>");
  }
  return { catalog, vector };
}

function runProbe(argv) {
  const args = parseProbeArguments(argv);
  const document = readManifestVectors(args.catalog, args.vector);
  const results = runVectorDocument(document);
  process.stdout.write(`${new TextDecoder().decode(canonicalize(results))}\n`);
}

function runExample() {
  const vectorsDocument = JSON.parse(readFileSync(
    path.join(repositoryRoot, "contract/generated/vectors/manifest.json"),
    "utf8",
  ));
  const vectors = new Map(vectorsDocument.vectors.map((vector) => [vector.vector_id, vector]));
  const input = (id) => {
    const vector = vectors.get(id);
    assert.ok(vector, `missing vector: ${id}`);
    return structuredClone(vector.input);
  };

  const manifestInput = input("manifest.accept.owned-namespaces");
  const manifest = validateManifest(manifestInput.value, {
    registeredExtensionNamespaces: manifestInput.registered_extension_namespaces ?? [],
    namespaceOwnerships: manifestInput.namespace_ownerships ?? [],
    ...(manifestInput.effective_now === undefined ? {} : { effectiveNow: manifestInput.effective_now }),
  });
  assert.equal(manifest.value.module_namespace, "com.acme.docs");
  assert.equal(
    validateEventType(manifest.value.module_namespace, manifest.value.events[0].event_type),
    "com.acme.docs.created",
  );

  const submissionInput = input("manifest.submission.accept");
  const submission = checkManifestSubmission(submissionInput.value, submissionInput.existing);

  const setInput = input("manifest-set.accept");
  const setValidation = validateManifestSet(setInput.value);

  const effectiveInput = input("effective-action.accept.critical");
  const effective = validateEffectiveAction(effectiveInput.value, {
    manifest: effectiveInput.manifest,
    policyApprovalRequired: effectiveInput.policy_approval_required,
    hookApprovalRequired: effectiveInput.hook_approval_required,
    ...(effectiveInput.approval_request_effective === undefined
      ? {}
      : { approvalRequestEffective: effectiveInput.approval_request_effective }),
  });
  const declaredAction = effectiveInput.manifest.actions.find(
    (action) => action.action === effectiveInput.value.action,
  );
  assert.ok(declaredAction);
  assert.equal(requiredEffectiveCategory(declaredAction, true, false), "CRITICAL_APPROVAL");

  const approvalInput = input("approval-request.accept.derived");
  const approval = deriveApprovalRequest({
    targetScopeDigest: approvalInput.target_scope_digest,
    approvalRequestAction: approvalInput.approval_request_action,
    approvalOperation: approvalInput.approval_operation,
    targetFieldProjection: approvalInput.target_field_projection,
    approvalRequestFieldProjection: approvalInput.approval_request_field_projection,
  });

  const actionUrn = "urn:omni:action:acme.docs:read";
  validateUrn("action", actionUrn);
  const parsedUrn = parseUrn(actionUrn, "action");

  const namespaceInput = input("namespace.accept.global");
  const ownership = validateNamespaceOwnership(namespaceInput.ownership, {
    kind: namespaceInput.kind,
    value: namespaceInput.value,
    effectiveNow: namespaceInput.effective_now,
  });
  const moduleNamespaceInput = input("namespace.accept.delegated-module-namespace");
  const moduleNamespaceOwnership = validateNamespaceOwnership(moduleNamespaceInput.ownership, {
    kind: moduleNamespaceInput.kind,
    value: moduleNamespaceInput.value,
    effectiveNow: moduleNamespaceInput.effective_now,
  });

  console.log(JSON.stringify({
    contract_version: "1.0",
    manifest: {
      module_namespace: manifest.value.module_namespace,
      manifest_digest: manifest.digest,
      canonical_bytes: manifest.canonical.length,
      submission: submission.status,
    },
    manifest_set: {
      digest: setValidation.digest,
      entry_count: setValidation.entries.length,
    },
    effective_action: {
      action: effective.value.action,
      declared_category: effective.value.declared_category,
      effective_category: effective.value.effective_category,
      digest: effective.digest,
    },
    approval_request: {
      operation_digest: approval.operationDigest,
      payload_digest: approval.payloadDigest,
      field_projection: approval.fieldProjection,
    },
    urn: parsedUrn,
    namespace: {
      value: ownership.value.namespace,
      candidate: ownership.namespace,
      owner_publisher_id: ownership.value.owner_publisher_id,
    },
    module_namespace_ownership: {
      candidate: moduleNamespaceOwnership.namespace,
      delegation: moduleNamespaceOwnership.value.delegation_id ?? null,
    },
  }, null, 2));
}

try {
  const args = process.argv.slice(2);
  if (args.length === 0) runExample();
  else runProbe(args);
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
}
