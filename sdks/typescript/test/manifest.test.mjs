import assert from "node:assert/strict";
import childProcess from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import test from "node:test";

import {
  ContractError,
  checkManifestSubmission,
  deriveApprovalRequest,
  effectiveActionDigest,
  eventSchemaDigest,
  manifestDigest,
  parseUrn,
  requiredEffectiveCategory,
  validateEffectiveAction,
  validateManifest,
  validateManifestSet,
  validateNamespaceOwnership,
  validateUrn,
} from "../dist/index.js";
import {
  assertContractError,
  deepFreeze,
  inputValue,
  vectorById,
  vectors,
} from "./helpers.mjs";
import { runVector } from "./vector-runner.mjs";

function manifestVector(id) {
  const vector = vectorById.get(id);
  assert.ok(vector, `missing manifest vector: ${id}`);
  return vector;
}

function manifestOptions(vector) {
  return {
    registeredExtensionNamespaces: vector.input.registered_extension_namespaces ?? [],
    namespaceOwnerships: vector.input.namespace_ownerships ?? [],
    ...(Object.hasOwn(vector.input, "effective_now") ? { effectiveNow: vector.input.effective_now } : {}),
  };
}

test("Manifest validation is closed, digest-bound and does not mutate frozen input", () => {
  const vector = manifestVector("manifest.accept.base");
  const value = deepFreeze(inputValue(vector));
  const before = JSON.stringify(value);
  const validation = validateManifest(value, manifestOptions(vector));
  assert.equal(validation.digest, vector.expected.digest);
  assert.equal(Buffer.from(validation.canonical).toString("hex"), vector.expected.canonical_hex);
  assert.equal(manifestDigest(value), validation.digest);
  assert.equal(JSON.stringify(value), before);

  const unknownRoot = structuredClone(value);
  unknownRoot.unknown = true;
  assertContractError(() => validateManifest(unknownRoot), "invalid_request");

  const unknownAction = structuredClone(value);
  unknownAction.actions[0].unknown = true;
  assertContractError(() => validateManifest(unknownAction), "invalid_request");

  const wrongDigest = structuredClone(value);
  wrongDigest.manifest_digest = `sha256:${"0".repeat(64)}`;
  assertContractError(() => validateManifest(wrongDigest), "integrity_error");
});

test("Manifest submission distinguishes accepted, idempotent replay and revision conflict", () => {
  for (const [id, status] of [
    ["manifest.submission.accept", "ACCEPTED"],
    ["manifest.submission.idempotent", "IDEMPOTENT"],
    ["manifest.submission.new-revision", "ACCEPTED"],
  ]) {
    const vector = manifestVector(id);
    const submission = checkManifestSubmission(vector.input.value, vector.input.existing);
    assert.equal(submission.status, status);
  }
  const conflict = manifestVector("manifest.submission.revision-conflict");
  assertContractError(
    () => checkManifestSubmission(conflict.input.value, conflict.input.existing),
    "revision_conflict",
  );
});

test("ManifestSet normalization ignores ordering and duplicate entries but binds changes", () => {
  const accepted = inputValue(manifestVector("manifest-set.accept"));
  const reordered = inputValue(manifestVector("manifest-set.reorder"));
  const deduped = inputValue(manifestVector("manifest-set.dedupe"));
  const first = validateManifestSet(accepted);
  const second = validateManifestSet(reordered);
  const third = validateManifestSet(deduped);
  assert.equal(first.digest, second.digest);
  assert.equal(first.digest, third.digest);
  assert.equal(Buffer.from(first.canonical).toString("hex"), Buffer.from(second.canonical).toString("hex"));

  const changed = structuredClone(accepted);
  changed.entries[0].action = "urn:omni:action:acme.docs:delete";
  const changedResult = validateManifestSet(changed);
  assert.notEqual(changedResult.digest, first.digest);

  const conflict = inputValue(manifestVector("manifest-set.revision-conflict"));
  assertContractError(() => validateManifestSet(conflict), "revision_conflict");
});

test("EffectiveAction enforces risk promotion and its complete digest", () => {
  const vector = manifestVector("effective-action.accept.critical");
  const input = deepFreeze(structuredClone(vector.input));
  const validation = validateEffectiveAction(input.value, {
    manifest: input.manifest,
    policyApprovalRequired: input.policy_approval_required,
    hookApprovalRequired: input.hook_approval_required,
    ...(input.approval_request_effective === undefined
      ? {}
      : { approvalRequestEffective: input.approval_request_effective }),
  });
  assert.equal(validation.digest, vector.expected.digest);
  assert.equal(effectiveActionDigest(input.value), validation.digest);
  assert.equal(validation.value.effective_category, "CRITICAL_APPROVAL");

  const declared = input.manifest.actions.find((action) => action.action === input.value.action);
  assert.ok(declared);
  assert.equal(requiredEffectiveCategory(declared, true, false), "CRITICAL_APPROVAL");
  assert.equal(requiredEffectiveCategory(declared, false, true), "CRITICAL_APPROVAL");
  assert.equal(requiredEffectiveCategory(declared, false, false), declared.declared_category);

  for (const id of [
    "effective-action.reject.downgrade",
    "effective-action.reject.promotion-required",
    "effective-action.reject.recursive-approval",
    "effective-action.reject.missing-approval-path",
  ]) {
    const rejected = manifestVector(id);
    const rejectedInput = structuredClone(rejected.input);
    assertContractError(() => validateEffectiveAction(rejectedInput.value, {
      manifest: rejectedInput.manifest,
      policyApprovalRequired: rejectedInput.policy_approval_required,
      hookApprovalRequired: rejectedInput.hook_approval_required,
      ...(rejectedInput.approval_request_effective === undefined
        ? {}
        : { approvalRequestEffective: rejectedInput.approval_request_effective }),
    }), rejected.expected.error_code);
  }
});

test("approval request derivation binds target scope, action and complete payload", () => {
  const vector = manifestVector("approval-request.accept.derived");
  const input = deepFreeze(structuredClone(vector.input));
  const derive = (value) => deriveApprovalRequest({
    targetScopeDigest: value.target_scope_digest,
    approvalRequestAction: value.approval_request_action,
    approvalOperation: value.approval_operation,
    targetFieldProjection: value.target_field_projection,
    approvalRequestFieldProjection: value.approval_request_field_projection,
  });
  const result = derive(input);
  assert.equal(result.operationDigest, vector.expected.operation_digest);
  assert.equal(result.payloadDigest, vector.expected.payload_digest);
  assert.equal(Buffer.from(result.operationCanonical).toString("hex"), vector.expected.canonical_hex);

  const changedScope = structuredClone(input);
  changedScope.target_scope_digest = `sha256:${"b".repeat(64)}`;
  assert.notEqual(derive(changedScope).operationDigest, result.operationDigest);

  const changedPayload = structuredClone(input);
  changedPayload.approval_operation.policy_revision = "12";
  assert.notEqual(derive(changedPayload).payloadDigest, result.payloadDigest);

  const escalated = structuredClone(manifestVector("approval-request.reject.field-escalation").input);
  assertContractError(() => derive(escalated), "forbidden");
});

test("URN and namespace validation use exact byte grammar and segment boundaries", () => {
  const accepted = [
    ["resource", "urn:omni:resource:acme.docs:document", "acme.docs"],
    ["action", "urn:omni:action:acme.docs:read", "acme.docs"],
    ["capability", "urn:omni:capability:foundation:approval.grant", "foundation"],
    ["meter", "urn:omni:meter:acme.docs:document.reads", "acme.docs"],
  ];
  for (const [kind, urn, namespace] of accepted) {
    assert.equal(validateUrn(kind, urn), urn);
    const parsed = parseUrn(urn, kind);
    assert.equal(parsed.namespace, namespace);
    assert.equal(parsed.scope, "GLOBAL");
  }
  for (const malformed of [
    "urn:omni:resource:Acme.docs:document",
    "urn:omni:resource:acme.docs:döcument",
    "urn:omni:action:acme..docs:read",
    "urn:omni:resource:xn--acme.docs:document",
  ]) {
    assertContractError(() => validateUrn(malformed.includes(":resource:") ? "resource" : "action", malformed), "invalid_urn");
  }

  const global = structuredClone(manifestVector("namespace.accept.global").input);
  assert.equal(validateNamespaceOwnership(global.ownership, {
    kind: global.kind,
    value: global.value,
    effectiveNow: global.effective_now,
  }).namespace, "acme.docs");

  const tenant = structuredClone(manifestVector("namespace.accept.delegated-tenant").input);
  assert.equal(validateNamespaceOwnership(tenant.ownership, {
    kind: tenant.kind,
    value: tenant.value,
    effectiveNow: tenant.effective_now,
  }).namespace, "tenant-acme:docs");

  const lookalike = structuredClone(manifestVector("namespace.reject.prefix-lookalike").input);
  assertContractError(() => validateNamespaceOwnership(lookalike.ownership, {
    kind: lookalike.kind,
    value: lookalike.value,
    effectiveNow: lookalike.effective_now,
  }), "forbidden");
});

test("event schema digest covers the canonical inline JSON Schema", () => {
  const input = inputValue(manifestVector("manifest.accept.base"));
  const event = input.events[0];
  assert.equal(eventSchemaDigest(event.data_schema.schema), event.data_schema.schema_digest);
  const changed = structuredClone(event.data_schema.schema);
  changed.properties.extra = { type: "string" };
  assert.notEqual(eventSchemaDigest(changed), event.data_schema.schema_digest);
});

test("all Manifest vectors stay pure under filesystem, process, network and fetch traps", (context) => {
  // This loop also runs snapshot vectors that reach the real policy deadline. Freeze the
  // clock during the trap check so outcomes depend on semantics rather than scheduling.
  context.mock.method(performance, "now", () => 0);
  const calls = [];
  const forbid = (kind) => () => {
    calls.push(kind);
    throw new Error(`forbidden side effect: ${kind}`);
  };
  const targets = [
    [fs, ["writeFileSync", "writeFile", "appendFileSync", "appendFile", "rmSync", "rm", "unlinkSync", "unlink", "mkdirSync", "mkdir", "renameSync", "rename", "copyFileSync", "copyFile", "createWriteStream"], "filesystem"],
    [net, ["connect", "createConnection"], "network"],
    [net.Socket.prototype, ["write", "connect"], "network"],
    [http, ["request", "get"], "network"],
    [https, ["request", "get"], "network"],
    [childProcess, ["spawn", "spawnSync", "exec", "execSync", "execFile", "execFileSync", "fork"], "process"],
    [globalThis, ["fetch"], "network"],
  ];
  for (const [target, methods, kind] of targets) {
    for (const method of methods) {
      if (typeof target[method] === "function") context.mock.method(target, method, forbid(`${kind}.${method}`));
    }
  }
  for (const vector of vectors.filter((item) => item.input && item.operation !== "problem")) {
    const before = JSON.stringify(vector);
    runVector(vector);
    assert.equal(JSON.stringify(vector), before, vector.vector_id);
  }
  assert.deepEqual(calls, []);
});
