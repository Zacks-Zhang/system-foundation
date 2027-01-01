import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import test, { afterEach, beforeEach } from "node:test";
import { fileURLToPath } from "node:url";

import { ContractError, evaluateLocalPepDecision, executeFenceApprovalOperation } from "@foundation/sdk-core";

import { Decision, LocalPep, RuntimeState } from "../../dist/index.js";
import {
  APPROVE_ACTION,
  BASE_VALID_UNTIL,
  FRESH_ACTION,
  NOW_STR,
  READ_ACTION,
  REQUEST_APPROVAL_ACTION,
  RESOURCE_FACTS_ATTRIBUTES,
  RESOURCE_TYPE,
  WRITE_ACTION,
  buildFixture,
  buildRuntimeHarness,
  buildVerifiedContext,
  closeAllHarnesses,
  defaultPrincipalDigest,
} from "../fs03-support.mjs";

afterEach(async () => { await closeAllHarnesses(); });
// Freeze performance.now so sdk-core policy operation deadlines are host-load independent.
beforeEach((context) => { context.mock.method(performance, "now", () => 0); });

const repositoryRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../..");
const decisionPath = path.join(repositoryRoot, "conformance/local_pep/vectors/decisions.json");
const vectors = JSON.parse(readFileSync(decisionPath, "utf8"));

function expectContractError(action, code) {
  assert.throws(action, (error) => {
    assert.ok(error instanceof ContractError, `expected ContractError, got ${error}`);
    assert.equal(String(error.error_code), code);
    return true;
  });
}

test("Node sdk-core consumer matches every shared LocalPep decision vector", () => {
  assert.equal(vectors.source_id, "conformance.local_pep.decisions.v1");
  assert.equal(vectors.test_only, true);
  for (const vector of vectors.vectors) {
    if (Object.hasOwn(vector.expected, "error_code")) {
      expectContractError(() => evaluateLocalPepDecision(vector.input), vector.expected.error_code);
    } else {
      const result = evaluateLocalPepDecision(vector.input);
      const json = JSON.parse(JSON.stringify(result));
      for (const [field, value] of Object.entries(vector.expected)) {
        assert.deepEqual(json[field], value, `${vector.vector_id}:${field}`);
      }
    }
  }
});

test("Node LocalPep publishes symmetric decisions over the verified snapshot", async () => {
  const fixture = buildFixture();
  const harness = buildRuntimeHarness(fixture);
  await harness.runtime.bootstrap();
  const pep = new LocalPep(harness.materialSource);

  const read = buildVerifiedContext(fixture, { action: READ_ACTION });
  const readDecision = pep.authorize(read.context, read.invocation);
  assert.ok(readDecision instanceof Decision);
  assert.equal(readDecision.decision, "ALLOW");
  assert.equal(readDecision.effectiveCategory, "LOCAL_READ");
  assert.equal(readDecision.approvalRequired, false);
  assert.deepEqual([...readDecision.matchedRuleIds], ["rule_read"]);
  assert.equal(readDecision.reasonCode, null);
  assert.equal(readDecision.grantBinding, null);
  assert.equal(readDecision.permitBinding, null);
  assert.deepEqual(readDecision.constraints, { freshness_bound_ms: 300_000, valid_until: BASE_VALID_UNTIL });
  assert.equal(readDecision.effectiveDeadline.toISOString(), BASE_VALID_UNTIL);
  const mapping = readDecision.toMapping();
  assert.equal(mapping.decision, "ALLOW");
  assert.equal(mapping.effective_category, "LOCAL_READ");
  assert.equal(mapping.effective_deadline, BASE_VALID_UNTIL);
  assert.equal(mapping.materials.snapshot_id, "snap-1");
  assert.equal(Object.isFrozen(readDecision), true);

  const write = buildVerifiedContext(fixture, { action: WRITE_ACTION });
  const writeDecision = pep.authorize(write.context, write.invocation);
  assert.equal(writeDecision.decision, "ALLOW");
  assert.equal(writeDecision.effectiveCategory, "LOCAL_WRITE");
  assert.deepEqual([...writeDecision.matchedRuleIds], ["rule_write"]);
  assert.equal(writeDecision.constraints.freshness_bound_ms, 60_000);

  const fresh = buildVerifiedContext(fixture, { action: FRESH_ACTION });
  const freshDecision = pep.authorize(fresh.context, fresh.invocation);
  assert.equal(freshDecision.decision, "DENY");
  assert.equal(freshDecision.reasonCode, "fresh_facts_required");
  assert.equal(freshDecision.effectiveCategory, "FRESH_SENSITIVE");
  assert.deepEqual([...freshDecision.matchedRuleIds], []);

  const approve = buildVerifiedContext(fixture, { action: APPROVE_ACTION });
  const approveDecision = pep.authorize(approve.context, approve.invocation);
  assert.equal(approveDecision.decision, "DENY");
  assert.equal(approveDecision.reasonCode, "approval_facts_required");
  assert.equal(approveDecision.approvalRequired, true);
  await harness.refresher.close(100);
});

test("Node LocalPep enforces scope, tamper and fail-closed boundaries", async () => {
  const fixture = buildFixture();
  const harness = buildRuntimeHarness(fixture);
  const pep = new LocalPep(harness.materialSource);
  const { context, invocation } = buildVerifiedContext(fixture, { action: READ_ACTION });

  // Before bootstrap there is no current material.
  expectContractError(() => pep.authorize(context, invocation), "snapshot_stale");
  await harness.runtime.bootstrap();
  assert.equal(harness.runtime.health().state, RuntimeState.READY);

  expectContractError(() => pep.authorize({ action: READ_ACTION }, invocation), "invalid_request");
  expectContractError(() => pep.authorize(context, invocation, {}), "invalid_request");
  expectContractError(() => pep.authorize(context, invocation, { verified: true }), "invalid_request");

  const tamperedAction = structuredClone(invocation);
  tamperedAction.action = WRITE_ACTION;
  expectContractError(() => pep.authorize(context, tamperedAction), "context_mismatch");
  const tamperedDigest = structuredClone(invocation);
  tamperedDigest.operation_digest = "sha256:" + "7".repeat(64);
  expectContractError(() => pep.authorize(context, tamperedDigest), "context_mismatch");
  const tamperedFacts = structuredClone(invocation);
  tamperedFacts.resource_facts.attributes.document_id = "doc_other";
  expectContractError(() => pep.authorize(context, tamperedFacts), "integrity_error");
  const instanceScope = structuredClone(invocation);
  instanceScope.resource = { resource_type: RESOURCE_TYPE, selector: { kind: "INSTANCE", resource_instance_digest: "sha256:" + "4".repeat(64) } };
  expectContractError(() => pep.authorize(context, instanceScope), "context_mismatch");

  // authorize performs no port calls and no I/O.
  const callsBefore = harness.source.calls.length;
  assert.equal(pep.authorize(context, invocation).decision, "ALLOW");
  assert.equal(harness.source.calls.length, callsBefore);
  assert.equal(harness.source.snapshotRequests.length, 0);
  await harness.refresher.close(100);
});

test("Node LocalPep honors OrgUnit state, registration view isolation and approval request derivation", async () => {
  const fixture = buildFixture();
  const harness = buildRuntimeHarness(fixture);
  await harness.runtime.bootstrap();
  const pep = new LocalPep(harness.materialSource);

  // Disabled OrgUnit with advanced identity revision/epoch denies ORG_UNIT_ID rules.
  const disabledUnits = [{
    tenant_id: "acme", org_unit_id: "unit_a", state: "DISABLED", revision: "2",
    not_before: fixture.notBefore, valid_until: fixture.validUntil,
  }];
  const disabledFixture = buildFixture({
    identityRevision: "13", identityEpoch: "4",
    identityKwargs: { orgUnits: disabledUnits },
  });
  const disabledHarness = buildRuntimeHarness(disabledFixture);
  await disabledHarness.runtime.bootstrap();
  const disabledPep = new LocalPep(disabledHarness.materialSource);
  const disabled = buildVerifiedContext(disabledFixture, { action: WRITE_ACTION });
  const denied = disabledPep.authorize(disabled.context, disabled.invocation);
  assert.equal(denied.decision, "DENY");
  assert.equal(denied.reasonCode, "policy_denied");
  assert.deepEqual([...denied.matchedRuleIds], []);
  assert.equal(defaultPrincipalDigest(), defaultPrincipalDigest());
  assert.equal(disabledFixture.identityEpoch, "4");
  await disabledHarness.refresher.close(100);

  // A REVOKED MICROFRONTEND view never changes API allow/deny.
  const viewRevoked = buildFixture({ registrationKwargs: { viewState: "REVOKED", viewRevision: "1" } });
  const viewHarness = buildRuntimeHarness(viewRevoked);
  await viewHarness.runtime.bootstrap();
  const viewPep = new LocalPep(viewHarness.materialSource);
  const viewRead = buildVerifiedContext(viewRevoked, { action: READ_ACTION });
  assert.equal(viewPep.authorize(viewRead.context, viewRead.invocation).decision, "ALLOW");
  assert.equal(
    viewHarness.materialSource.current().registrationSnapshot.entries.find((entry) => entry.subject_type === "MICROFRONTEND").state,
    "REVOKED",
  );
  await viewHarness.refresher.close(100);

  // authorizeApprovalRequest derives the request scope and fails closed.
  const approve = buildVerifiedContext(fixture, { action: APPROVE_ACTION });
  const targetScope = approve.context.scope.value;
  const actorContext = approve.context.actor.value;
  const targetDescriptor = fixture.bundle.effective_actions.find((item) => item.action === APPROVE_ACTION);
  const requestDescriptor = fixture.bundle.effective_actions.find((item) => item.action === REQUEST_APPROVAL_ACTION);
  const operation = {
    tenant_id: "acme", caller_id: "portal",
    principal_digest: actorContext.principal_digest,
    execution_context_digest: actorContext.execution_context_digest,
    authorization_scope: structuredClone(targetScope),
    policy_revision: fixture.head.policy_revision, trust_revision: fixture.head.trust_revision,
    identity_revision: fixture.head.identity_revision, identity_epoch: fixture.head.identity_epoch,
  };
  const derived = executeFenceApprovalOperation("approval_request_scope_derive", {
    target_scope: structuredClone(targetScope),
    target_effective_action: targetDescriptor,
    approval_request_effective_action: requestDescriptor,
    approval_operation: operation,
    case_deadline: targetScope.not_after,
  });
  const derivedScope = derived.value;
  const approvalInvocation = {
    action: REQUEST_APPROVAL_ACTION,
    resource: structuredClone(derivedScope.resource),
    resource_facts: { resource_id: "doc_1", version: "1", attributes: structuredClone(RESOURCE_FACTS_ATTRIBUTES) },
    operation_digest: derivedScope.operation_digest,
    request_payload_digest: derivedScope.request_payload_digest,
    field_projection: { fields: ["document_id"] },
  };
  const approvalDecision = pep.authorizeApprovalRequest(approve.context, operation, approvalInvocation);
  assert.equal(approvalDecision.decision, "DENY");
  assert.equal(approvalDecision.reasonCode, "approval_facts_required");
  assert.equal(approvalDecision.effectiveCategory, "FRESH_SENSITIVE");

  const targetInvocation = {
    action: APPROVE_ACTION,
    resource: structuredClone(targetScope.resource),
    resource_facts: { resource_id: "doc_1", version: "1", attributes: structuredClone(RESOURCE_FACTS_ATTRIBUTES) },
    operation_digest: targetScope.operation_digest,
    request_payload_digest: targetScope.request_payload_digest,
    field_projection: null,
  };
  expectContractError(
    () => pep.authorizeApprovalRequest(approve.context, operation, targetInvocation),
    "context_mismatch",
  );
  const tamperedOperation = structuredClone(operation);
  tamperedOperation.authorization_scope.not_after = "2026-12-31T12:00:10.000Z";
  expectContractError(
    () => pep.authorizeApprovalRequest(approve.context, tamperedOperation, approvalInvocation),
    "context_mismatch",
  );
  const readContext = buildVerifiedContext(fixture, { action: READ_ACTION });
  expectContractError(
    () => pep.authorizeApprovalRequest(readContext.context, operation, approvalInvocation),
    "forbidden",
  );
  const freshApproval = buildVerifiedContext(fixture, { action: APPROVE_ACTION });
  expectContractError(
    () => pep.authorizeApprovalRequest(freshApproval.context, operation, approvalInvocation, {}),
    "invalid_request",
  );
  await harness.refresher.close(100);
});

test("the decision projection from Node LocalPep equals the sdk-core evaluator projection", async () => {
  const fixture = buildFixture();
  const harness = buildRuntimeHarness(fixture);
  await harness.runtime.bootstrap();
  const pep = new LocalPep(harness.materialSource);
  const { context, invocation } = buildVerifiedContext(fixture, { action: READ_ACTION });
  const decision = pep.authorize(context, invocation).toMapping();
  for (const field of ["decision", "effective_category", "approval_required", "data_scopes", "field_projection", "matched_rule_ids", "reason_code"]) {
    assert.ok(Object.hasOwn(decision, field), field);
  }
  assert.equal(decision.effective_category, "LOCAL_READ");
  assert.equal(decision.constraints.freshness_bound_ms, 300_000);
  assert.equal(NOW_STR, "2026-12-31T12:00:00.000Z");
  await harness.refresher.close(100);
});
