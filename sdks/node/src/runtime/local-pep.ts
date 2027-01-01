/**
 * FS-03 Node LocalPep: synchronous, no-I/O local policy decision point.
 *
 * Wraps the sdk-core language-neutral evaluator
 * (``evaluateLocalPepDecision``) with the verified FS-02 context and the
 * current immutable FS-03 VerifiedPolicySnapshot. Mirrors
 * sdks/python/src/foundation_sdk/runtime/local_pep.py: selector, OrgUnit,
 * registration, effective-risk and freshness checks are symmetric and pinned by
 * the shared conformance/local_pep/vectors/decisions.json suite.
 *
 * FS-04 VerifiedFreshFacts and FS-04B approval runtime are UNCOVERED here:
 * fresh facts are always fail-closed and CRITICAL_APPROVAL never receives a
 * Grant or ExecutionPermit binding in FS-03.
 */

import {
  ContractError,
  canonicalize,
  evaluateLocalPepDecision,
  executionContextDigest,
  executeFenceApprovalOperation,
  validateActionInvocation,
  validateResourceFacts,
  type LocalPepDecisionResult,
  type VerifiedContext,
} from "@foundation/sdk-core";

import { contractError, isRecord } from "./errors.js";
import type { PolicyMaterialSource, VerifiedPolicySnapshot } from "./policy-materials.js";

type RecordValue = Record<string, unknown>;

const DECISION_INPUT_SCHEMA = "omni.foundation.local-pep-decision-input.v1";
const DEFAULT_MAX_INSTRUCTIONS = 4096;
const DEFAULT_MAX_DURATION_MS = 50.0;
const TIME_FORMAT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const CATEGORY_RANK: Readonly<Record<string, number>> = {
  PUBLIC_NONSECURITY: 0,
  LOCAL_READ: 1,
  LOCAL_WRITE: 2,
  FRESH_SENSITIVE: 3,
  CRITICAL_APPROVAL: 4,
};

function invalid(message: string, code = "invalid_request"): ContractError {
  return contractError(code, message);
}

function canonicalTime(value: Date): string {
  return value.toISOString();
}

function parseWireTime(value: unknown, label: string): Date {
  if (typeof value !== "string" || !TIME_FORMAT.test(value)) {
    throw invalid(`${label} must use YYYY-MM-DDTHH:mm:ss.sssZ`);
  }
  const parsed = new Date(value);
  if (!Number.isFinite(parsed.getTime()) || parsed.toISOString() !== value) {
    throw invalid(`${label} is not a canonical UTC millisecond time`);
  }
  return parsed;
}

function same(left: unknown, right: unknown): boolean {
  return Buffer.from(canonicalize(left)).equals(Buffer.from(canonicalize(right)));
}

export class Decision {
  readonly decision: "ALLOW" | "DENY" | "APPROVAL_REQUIRED";
  readonly effectiveCategory: string;
  readonly approvalRequired: boolean;
  readonly dataScopes: readonly RecordValue[];
  readonly fieldProjection: RecordValue | null;
  readonly matchedRuleIds: readonly string[];
  readonly reasonCode: string | null;
  readonly materials: RecordValue;
  readonly grantBinding = null;
  readonly permitBinding = null;
  readonly effectiveDeadline: Date | null;
  readonly constraints: RecordValue;

  constructor(init: {
    decision: "ALLOW" | "DENY" | "APPROVAL_REQUIRED";
    effectiveCategory: string;
    approvalRequired: boolean;
    dataScopes: readonly RecordValue[];
    fieldProjection: RecordValue | null;
    matchedRuleIds: readonly string[];
    reasonCode: string | null;
    materials: RecordValue;
    effectiveDeadline: Date | null;
    constraints: RecordValue;
  }) {
    this.decision = init.decision;
    this.effectiveCategory = init.effectiveCategory;
    this.approvalRequired = init.approvalRequired;
    this.dataScopes = Object.freeze(init.dataScopes.map((scope) => Object.freeze(structuredClone(scope))));
    this.fieldProjection = init.fieldProjection === null ? null : Object.freeze(structuredClone(init.fieldProjection));
    this.matchedRuleIds = Object.freeze([...init.matchedRuleIds]);
    this.reasonCode = init.reasonCode;
    this.materials = Object.freeze(structuredClone(init.materials));
    this.effectiveDeadline = init.effectiveDeadline === null ? null : new Date(init.effectiveDeadline.getTime());
    this.constraints = Object.freeze(structuredClone(init.constraints));
    Object.freeze(this);
  }

  toMapping(): RecordValue {
    return {
      decision: this.decision,
      effective_category: this.effectiveCategory,
      approval_required: this.approvalRequired,
      data_scopes: structuredClone(this.dataScopes) as unknown,
      field_projection: this.fieldProjection === null ? null : structuredClone(this.fieldProjection),
      matched_rule_ids: [...this.matchedRuleIds],
      reason_code: this.reasonCode,
      materials: structuredClone(this.materials),
      grant_binding: this.grantBinding,
      permit_binding: this.permitBinding,
      effective_deadline: this.effectiveDeadline === null ? null : canonicalTime(this.effectiveDeadline),
      constraints: structuredClone(this.constraints),
    };
  }
}

function requireIdentityRecord(
  snapshot: VerifiedPolicySnapshot,
  kind: string,
  key: string,
  effectiveNow: string,
  label: string,
): RecordValue {
  const record = snapshot.identityRecord(kind, key);
  if (record === null) throw contractError("forbidden", `${label} is absent from the current IdentitySnapshot`);
  if (record.state !== "ACTIVE") throw contractError("forbidden", `${label} is not ACTIVE`);
  if (!((record.not_before as string) <= effectiveNow && effectiveNow < (record.valid_until as string))) {
    throw contractError("forbidden", `${label} is outside its validity window`);
  }
  return record;
}

export class LocalPep {
  readonly #source: PolicyMaterialSource;

  constructor(materialSource: PolicyMaterialSource) {
    if (
      materialSource === null
      || typeof materialSource !== "object"
      || typeof materialSource.current !== "function"
      || typeof materialSource.effectiveNow !== "function"
    ) {
      throw invalid("LocalPep requires a PolicyMaterialSource");
    }
    this.#source = materialSource;
  }

  authorize(context: VerifiedContext, invocation: unknown, freshFacts: unknown = null): Decision {
    return this.#authorize(context, invocation, freshFacts, null);
  }

  authorizeApprovalRequest(
    context: VerifiedContext,
    approvalOperation: unknown,
    invocation: unknown,
    freshFacts: unknown = null,
  ): Decision {
    return this.#authorize(context, invocation, freshFacts, approvalOperation);
  }

  #authorize(
    context: VerifiedContext,
    invocation: unknown,
    freshFacts: unknown,
    approvalOperation: unknown,
  ): Decision {
    if (freshFacts !== null && freshFacts !== undefined) {
      throw invalid("FS-03 does not verify fresh facts; VerifiedFreshFacts is provided by FS-04");
    }
    if (
      !isRecord(context)
      || !isRecord(context.actor)
      || !isRecord(context.scope)
      || context.authorizationScope === undefined
      || !(context.expiresAt instanceof Date)
      || typeof context.scope.digest !== "string"
    ) {
      throw invalid("context must be a VerifiedContext produced by verifyContextEnvelope");
    }
    const snapshot = this.#source.current();
    if (snapshot === null) {
      throw contractError("snapshot_stale", "no current verified policy snapshot is published");
    }
    const effectiveNowDate = this.#source.effectiveNow();
    const effectiveNow = canonicalTime(effectiveNowDate);
    const actorContext = context.actor.value as RecordValue;
    const principal = actorContext.principal as RecordValue;
    const execution = actorContext.execution as RecordValue;
    if (!isRecord(principal) || !isRecord(execution)) throw invalid("VerifiedContext actor is malformed");
    const scopeValue = context.scope.value as RecordValue;
    if (!isRecord(scopeValue)) throw invalid("VerifiedContext scope is malformed");

    // First step (sdk-design 7.2 step 1 / 2.1.1): compare the actual
    // ActionInvocation against the sealed scope and the current signed
    // EffectiveActionDescriptor / ResourceDescriptor before any context
    // currentness or time-window check.
    let comparisonScope = scopeValue;
    let approvalRequestDescriptor: RecordValue | null = null;
    if (approvalOperation !== null && approvalOperation !== undefined) {
      if (executionContextDigest(execution) !== actorContext.execution_context_digest) {
        throw invalid("ActorContext execution_context_digest mismatch", "integrity_error");
      }
      const derived = this.#deriveApprovalScope(
        snapshot,
        context,
        principal,
        actorContext,
        approvalOperation,
        scopeValue,
      );
      comparisonScope = derived.scope;
      approvalRequestDescriptor = derived.requestDescriptor;
      if (!isRecord(invocation)) throw invalid("invocation must be an ActionInvocation object");
      // The derived scope is a trusted deterministic derivation; validate the
      // invocation binding against it manually (no caller-supplied derived scope).
      validateApprovalRequestInvocation(invocation, comparisonScope, derived.resourceDescriptor, derived.declaredFields);
    } else {
      validateActionInvocation(invocation, { verifiedScope: context.authorizationScope });
      if (!isRecord(invocation)) throw invalid("invocation must be an ActionInvocation object");
    }
    const action = invocation.action as string;
    const descriptor = snapshot.effectiveAction(action);
    if (descriptor === null) throw contractError("integrity_error", "request action has no EffectiveActionDescriptor");
    const resourceDescriptor = snapshot.resourceDescriptorForAction(action);
    if (resourceDescriptor === null) throw contractError("integrity_error", "action has no signed ResourceDescriptor");
    validateInvocationAgainstCurrentDescriptors(invocation, comparisonScope, descriptor, resourceDescriptor);

    // Context currentness, identity records, session/delegation state and time windows.
    if (effectiveNow >= canonicalTime(context.expiresAt)) {
      throw contractError("snapshot_stale", "VerifiedContext has expired at effective_now");
    }
    if (effectiveNow >= (scopeValue.not_after as string)) {
      throw contractError("snapshot_stale", "effective_now reached the AuthorizationScope not_after");
    }
    if (executionContextDigest(execution) !== actorContext.execution_context_digest) {
      throw invalid("ActorContext execution_context_digest mismatch", "integrity_error");
    }
    const head = snapshot.head;
    if (
      String(execution.identity_revision) !== String(head.identity_revision)
      || String(execution.identity_epoch) !== String(head.identity_epoch)
    ) {
      throw contractError("context_mismatch", "VerifiedContext identity revision/epoch differs from the current snapshot head");
    }
    const identity = snapshot.identitySnapshot;
    const tenantId = principal.tenant_id as string;
    const callerId = principal.caller_id as string;
    const identityScope = identity.scope as RecordValue;
    if (identityScope.tenant_id !== null && identityScope.tenant_id !== tenantId) {
      throw contractError("context_mismatch", "principal tenant differs from the snapshot scope");
    }
    const actorKind = principal.actor_kind as string;
    const endUser = principal.end_user as RecordValue | null;
    if (actorKind === "CALLER_ONLY") {
      if (endUser !== null || execution.assertion_reference !== null) {
        throw contractError("context_mismatch", "CALLER_ONLY principal must not carry an end user or assertion");
      }
    } else if (endUser === null || execution.assertion_reference === null) {
      throw contractError("context_mismatch", "END_USER principal requires an end user and assertion reference");
    }
    requireIdentityRecord(snapshot, "callers", callerId, effectiveNow, "caller");
    const client = principal.client as RecordValue;
    const mapping = requireIdentityRecord(snapshot, "clients", client.mapping_id as string, effectiveNow, "client mapping");
    if (mapping.caller_id !== callerId || mapping.client_id !== client.client_id) {
      throw contractError("context_mismatch", "client mapping record differs from the principal");
    }
    let membershipActive = false;
    if (endUser !== null) {
      requireIdentityRecord(snapshot, "users", endUser.user_id as string, effectiveNow, "user");
      const membership = snapshot.identityRecord("memberships", endUser.membership_id as string);
      if (membership !== null) {
        const windowOk = (membership.not_before as string) <= effectiveNow && effectiveNow < (membership.valid_until as string);
        if (membership.state === "ACTIVE" && windowOk) {
          if (membership.user_id !== endUser.user_id) {
            throw contractError("context_mismatch", "membership record user_id differs from the principal");
          }
          const membershipUnits = new Set(membership.org_unit_ids as string[]);
          if ((endUser.org_unit_ids as string[]).some((unit) => !membershipUnits.has(unit))) {
            throw contractError("context_mismatch", "principal org_unit_ids exceed the membership record");
          }
          membershipActive = true;
        }
      }
    }
    const session = execution.session as RecordValue | null;
    if (session !== null) {
      const record = snapshot.identityRecord("sessions", session.session_id as string);
      if (record === null || record.state !== "ACTIVE") {
        throw contractError("forbidden", "session record is absent or not ACTIVE");
      }
      if (
        record.session_epoch !== session.session_epoch
        || record.revision !== session.session_revision
        || !((record.not_before as string) <= effectiveNow && effectiveNow < (record.valid_until as string))
      ) {
        throw contractError("context_mismatch", "session record differs from the execution context");
      }
      if (endUser === null || record.user_id !== endUser.user_id || record.caller_id !== callerId) {
        throw contractError("context_mismatch", "session record is bound to another principal");
      }
    }
    const delegation = execution.delegation as RecordValue | null;
    if (delegation !== null) {
      const refs = delegation.chain_refs as RecordValue[];
      for (const ref of refs) {
        const record = snapshot.identityRecord("delegations", ref.delegation_id as string);
        if (record === null || record.state !== "ACTIVE") {
          throw contractError("forbidden", "delegation record is absent or not ACTIVE");
        }
        if (
          record.revision !== ref.delegation_revision
          || !((record.not_before as string) <= effectiveNow && effectiveNow < (record.valid_until as string))
        ) {
          throw contractError("context_mismatch", "delegation record differs from the execution context");
        }
      }
      const leaf = snapshot.identityRecord("delegations", refs[refs.length - 1]?.delegation_id as string);
      if (leaf === null || leaf.chain_digest !== delegation.chain_digest) {
        throw contractError("context_mismatch", "delegation chain digest differs from current records");
      }
    }

    const manifestEntry = snapshot.manifestEntry(descriptor.manifest_digest as string);
    const decisionGate = approvalRequestDescriptor ?? descriptor;
    const registration = snapshot.registrationSnapshot;
    const workloadId = (registration.coverage as RecordValue).requesting_workload_id as string;
    if (manifestEntry === null || manifestEntry.state !== "ACTIVE") {
      return this.#decision(snapshot, {
        decision: "DENY",
        effectiveCategory: descriptor.effective_category as string,
        approvalRequired: descriptor.effective_category === "CRITICAL_APPROVAL",
        dataScopes: [],
        fieldProjection: null,
        matchedRuleIds: [],
        reasonCode: "registration_not_active",
        freshnessBoundMs: null,
        validUntil: null,
        effectiveDeadline: null,
      });
    }
    const resourceFacts = invocation.resource_facts as RecordValue;
    const typeMap = snapshot.resourceAttributeTypeMap();
    const environment: RecordValue = {
      tenant: { tenant_id: tenantId },
      caller: { caller_id: callerId },
      actor: {
        user_id: endUser === null ? null : endUser.user_id,
        membership_active: membershipActive,
        org_unit_ids: endUser === null ? [] : [...(endUser.org_unit_ids as string[])],
        principal_digest: actorContext.principal_digest,
        membership_id: endUser === null ? null : endUser.membership_id,
      },
      request: {
        action: comparisonScope.action,
        resource_type: (comparisonScope.resource as RecordValue).resource_type,
      },
      resource_attribute: structuredClone(resourceFacts.attributes as RecordValue),
      org_units: snapshot.orgUnitRecords(),
    };
    const freshness: RecordValue = {
      attestation_issued_at: canonicalTime(snapshot.issuedAt),
      attestation_max_stale_ms: snapshot.maxStaleMs,
      bundle_max_stale_ms: snapshot.maxStaleMs,
      descriptor_effective_max_stale_ms: decisionGate.effective_max_stale_ms,
      valid_until: {
        attestation: canonicalTime(snapshot.validUntil),
        bundle: canonicalTime(snapshot.validUntil),
        trust: canonicalTime(snapshot.validUntil),
        identity: canonicalTime(snapshot.validUntil),
      },
      scope_not_after: comparisonScope.not_after,
    };
    let projection = evaluateLocalPepDecision({
      schema: DECISION_INPUT_SCHEMA,
      bundle: snapshot.policyBundle,
      type_map: typeMap,
      environment,
      workload_id: workloadId,
      registration_snapshot: registration,
      effective_now: effectiveNow,
      authorization_baseline: structuredClone(comparisonScope),
      max_instructions: DEFAULT_MAX_INSTRUCTIONS,
      max_duration_ms: DEFAULT_MAX_DURATION_MS,
      freshness,
    });
    if (approvalOperation !== null && approvalOperation !== undefined && projection.reason_code === "fresh_facts_required") {
      projection = { ...projection, reason_code: "approval_facts_required" };
    }
    return this.#decision(snapshot, {
      decision: projection.decision,
      effectiveCategory: projection.effective_category,
      approvalRequired: projection.approval_required,
      dataScopes: projection.data_scopes,
      fieldProjection: projection.field_projection,
      matchedRuleIds: projection.matched_rule_ids,
      reasonCode: projection.reason_code,
      freshnessBoundMs: projection.freshness_bound_ms,
      validUntil: projection.valid_until,
      effectiveDeadline: projection.effective_deadline === null ? null : parseWireTime(projection.effective_deadline, "effective_deadline"),
    });
  }

  #deriveApprovalScope(
    snapshot: VerifiedPolicySnapshot,
    context: VerifiedContext,
    principal: RecordValue,
    actorContext: RecordValue,
    approvalOperation: unknown,
    targetScope: RecordValue,
  ): { scope: RecordValue; requestDescriptor: RecordValue; resourceDescriptor: RecordValue; declaredFields: string[] } {
    if (!isRecord(approvalOperation)) throw invalid("approval_operation must be an ApprovalOperation object");
    const targetAction = targetScope.action as string;
    const targetDescriptor = snapshot.effectiveAction(targetAction);
    if (targetDescriptor === null) throw contractError("integrity_error", "approval target has no EffectiveActionDescriptor");
    if (targetDescriptor.effective_category !== "CRITICAL_APPROVAL") {
      throw invalid("authorizeApprovalRequest requires a CRITICAL_APPROVAL target", "forbidden");
    }
    const requestAction = targetDescriptor.approval_request_action;
    const requestDescriptor = typeof requestAction === "string" ? snapshot.effectiveAction(requestAction) : null;
    if (requestDescriptor === null) throw contractError("integrity_error", "approval request action has no EffectiveActionDescriptor");
    executeFenceApprovalOperation("approval_operation_digest", { approval_operation: approvalOperation });
    if (!same(approvalOperation.authorization_scope, targetScope)) {
      throw contractError("context_mismatch", "ApprovalOperation authorization_scope differs from the target scope");
    }
    if (
      approvalOperation.principal_digest !== actorContext.principal_digest
      || approvalOperation.execution_context_digest !== actorContext.execution_context_digest
    ) {
      throw contractError("context_mismatch", "ApprovalOperation principal or execution digest mismatch");
    }
    if (approvalOperation.tenant_id !== principal.tenant_id || approvalOperation.caller_id !== principal.caller_id) {
      throw contractError("context_mismatch", "ApprovalOperation tenant or caller mismatch");
    }
    const derived = executeFenceApprovalOperation("approval_request_scope_derive", {
      target_scope: structuredClone(targetScope),
      target_effective_action: targetDescriptor,
      approval_request_effective_action: requestDescriptor,
      approval_operation: approvalOperation,
      case_deadline: targetScope.not_after,
    });
    const scope = derived.value as RecordValue;
    const resourceDescriptor = snapshot.resourceDescriptorForAction(requestAction as string);
    if (resourceDescriptor === null) throw contractError("integrity_error", "action has no signed ResourceDescriptor");
    return {
      scope,
      requestDescriptor,
      resourceDescriptor,
      declaredFields: (resourceDescriptor.attributes as RecordValue[]).map((attribute) => attribute.name as string),
    };
  }

  #decision(
    snapshot: VerifiedPolicySnapshot,
    init: {
      decision: "ALLOW" | "DENY" | "APPROVAL_REQUIRED";
      effectiveCategory: string;
      approvalRequired: boolean;
      dataScopes: readonly RecordValue[];
      fieldProjection: RecordValue | null;
      matchedRuleIds: readonly string[];
      reasonCode: string | null;
      freshnessBoundMs: number | null;
      validUntil: string | null;
      effectiveDeadline: Date | null;
    },
  ): Decision {
    return new Decision({
      decision: init.decision,
      effectiveCategory: init.effectiveCategory,
      approvalRequired: init.approvalRequired,
      dataScopes: init.dataScopes,
      fieldProjection: init.fieldProjection,
      matchedRuleIds: init.matchedRuleIds,
      reasonCode: init.reasonCode,
      materials: snapshot.materials(),
      effectiveDeadline: init.effectiveDeadline,
      constraints: { freshness_bound_ms: init.freshnessBoundMs, valid_until: init.validUntil },
    });
  }
}

function validateApprovalRequestInvocation(
  invocation: unknown,
  derivedScope: RecordValue,
  resourceDescriptor: RecordValue,
  declaredFields: readonly string[],
): void {
  if (!isRecord(invocation)) throw invalid("invocation must be an ActionInvocation object");
  for (const field of ["action", "resource", "operation_digest", "request_payload_digest"]) {
    if (!same(invocation[field], derivedScope[field])) {
      throw contractError("context_mismatch", `ActionInvocation ${field} differs from the derived approval request scope`);
    }
  }
  const actualProjection = invocation.field_projection as RecordValue | null;
  if (actualProjection !== null) {
    if (
      !isRecord(actualProjection)
      || !Array.isArray(actualProjection.fields)
      || (actualProjection.fields as string[]).some((field) => !declaredFields.includes(field))
    ) {
      throw invalid("ActionInvocation projects an undeclared field");
    }
  }
  const expectedProjection = derivedScope.field_projection as RecordValue | null;
  if (expectedProjection !== null) {
    if (
      actualProjection === null
      || !isRecord(actualProjection)
      || !Array.isArray(actualProjection.fields)
      || !(actualProjection.fields as string[]).every((field) => (expectedProjection.fields as string[]).includes(field))
    ) {
      throw contractError("forbidden", "ActionInvocation widens the signed field projection");
    }
  }
  const facts = validateResourceFacts(invocation.resource_facts, { resourceDescriptor });
  if (facts.digest !== derivedScope.resource_attribute_digest) {
    throw contractError("integrity_error", "ActionInvocation ResourceFacts differ from the derived approval request scope");
  }
}

// Mirrors the current-descriptor checks in the frozen Python
// validate_action_invocation: the sealed scope and the invocation's
// ResourceFacts must bind to the current snapshot's signed
// EffectiveActionDescriptor and ResourceDescriptor (not only the verify-time
// descriptors sealed in the context envelope).
function validateInvocationAgainstCurrentDescriptors(
  invocation: RecordValue,
  scopeValue: RecordValue,
  effectiveAction: RecordValue,
  resourceDescriptor: RecordValue,
): void {
  const resource = invocation.resource as RecordValue;
  if (!isRecord(resource) || resource.resource_type !== resourceDescriptor.resource_type) {
    throw invalid("ActionInvocation resource_type differs from ResourceDescriptor");
  }
  if (scopeValue.action !== effectiveAction.action) {
    throw contractError("context_mismatch", "VerifiedAuthorizationScope action differs from current effective action");
  }
  const scopeResource = scopeValue.resource as RecordValue;
  if (!isRecord(scopeResource) || scopeResource.resource_type !== effectiveAction.resource_type) {
    throw contractError("context_mismatch", "VerifiedAuthorizationScope resource type differs from current effective action");
  }
  if (
    CATEGORY_RANK[scopeValue.effective_freshness_class as string] as number
    < (CATEGORY_RANK[effectiveAction.effective_category as string] as number)
  ) {
    throw invalid("VerifiedAuthorizationScope lowers the current effective freshness class");
  }
  if (effectiveAction.effective_category === "CRITICAL_APPROVAL" && scopeValue.approval_required !== true) {
    throw invalid("current CRITICAL_APPROVAL requires scope approval");
  }
  const declaredFields = (resourceDescriptor.attributes as RecordValue[]).map((attribute) => attribute.name as string);
  const actualProjection = invocation.field_projection;
  if (actualProjection !== null && actualProjection !== undefined) {
    if (
      !isRecord(actualProjection)
      || !Array.isArray(actualProjection.fields)
      || (actualProjection.fields as unknown[]).some((field) => !declaredFields.includes(field as string))
    ) {
      throw invalid("ActionInvocation projects an undeclared field");
    }
  }
  const facts = validateResourceFacts(invocation.resource_facts, { resourceDescriptor });
  if (facts.digest !== scopeValue.resource_attribute_digest) {
    throw contractError("integrity_error", "ActionInvocation ResourceFacts differ from the signed scope");
  }
}

export type { LocalPepDecisionResult };
