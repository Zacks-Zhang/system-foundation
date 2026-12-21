import { Ajv2020 } from "ajv/dist/2020.js";
import type { ValidateFunction } from "ajv";
import addFormatsModule from "ajv-formats";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils.js";

import {
  approvalCallbackSchema,
  approvalCaseSchema,
  approvalDecisionSchema,
  approvalGrantSchema,
  approvalOperationSchema,
  authorizationScopeSchema,
  executionPermitRequestSchema,
  executionPermitResponseSchema,
  executionPermitSchema,
  fenceResponseSchema,
  permitConsumptionSchema,
} from "./_generated/index.js";
import { ContractError } from "./errors.js";
import { canonicalize } from "./json.js";
import { deriveApprovalRequest } from "./manifest.js";

type Obj = Record<string, unknown>;
export type FenceApprovalMaterial = {
  readonly canonical: Uint8Array;
  readonly digest: string;
  readonly value: unknown;
};

export const FENCE_APPROVAL_OPERATIONS = [
  "approval_operation_digest",
  "approval_request_scope_derive",
  "approval_case_create",
  "approval_case_decide",
  "approval_callback_apply",
  "approval_grant_revoke",
  "execution_permit_logical_digest",
  "execution_permit_digest",
  "execution_permit_issue_or_recover",
  "execution_permit_discover",
  "permit_consumption_register",
  "permit_send_start",
  "permit_send_outcome",
  "fence_state_digest",
] as const;

const APPROVAL_OPERATION_DOMAIN = "omni.foundation.approval-operation.v1";
const APPROVAL_CASE_DOMAIN = "omni.foundation.approval-case.v1";
const APPROVAL_CALLBACK_DOMAIN = "omni.foundation.approval-callback.v1";
const APPROVAL_GRANT_DOMAIN = "omni.foundation.approval-grant.v1";
const EXECUTION_PERMIT_REQUEST_DOMAIN = "omni.foundation.execution-permit-request.v1";
const EXECUTION_PERMIT_DOMAIN = "omni.foundation.execution-permit.v1";
const EXECUTION_PERMIT_RESPONSE_DOMAIN = "omni.foundation.execution-permit-response.v1";
const FENCE_RESPONSE_DOMAIN = "omni.foundation.fence-response.v1";
const FENCE_ATTESTATION_DOMAIN = "omni.foundation.fence-attestation.v1";
const FENCE_IDENTITY_FACTS_DOMAIN = "omni.foundation.fence-identity-facts.v1";
const FENCE_STATE_DOMAIN = "omni.foundation.fence-state.v1";
const REGISTRATION_FACTS_DOMAIN = "omni.foundation.registration-facts.v1";
const AUTHORIZATION_SCOPE_DOMAIN = "omni.foundation.authorization-scope.v1";
const APPROVAL_REQUEST_OPERATION_DOMAIN = "omni.foundation.approval-request-operation.v1";
const APPROVAL_REQUEST_PAYLOAD_DOMAIN = "omni.foundation.approval-request-payload.v1";
const FIELD_PROJECTION_DOMAIN = "omni.foundation.field-projection.v1";
const RESULT_DOMAIN = "omni.foundation.fence-approval-reference-result.v1";
const CASE_CREATE_OPERATION = "APPROVAL_CASE_CREATE";
const MAX_SEND_ATTEMPTS = 3;

const ajv = new Ajv2020({ allErrors: true, ownProperties: true, strict: true, strictRequired: false, validateFormats: true });
const addFormats = addFormatsModule.default;
addFormats(ajv);
for (const keyword of ["x-revision-max", "x-catalog-digest", "x-contract-version", "x-source-id"]) {
  ajv.addKeyword({ keyword, schemaType: "string", code: () => undefined });
}
for (const keyword of ["x-unordered", "x-deduplicate-before-digest", "x-bounded-map"]) {
  ajv.addKeyword({ keyword, schemaType: "boolean", code: () => undefined });
}

const validators = new Map<unknown, ValidateFunction>();
function validator(schema: unknown): ValidateFunction {
  let cached = validators.get(schema);
  if (cached === undefined) {
    cached = ajv.compile(schema as object);
    validators.set(schema, cached);
  }
  return cached;
}

function invalid(message: string, errorCode: "invalid_request" | "integrity_error" | "forbidden" | "idempotency_conflict" | "grant_invalid" | "context_mismatch" | "snapshot_stale" | "revision_conflict" | "not_found" = "invalid_request"): ContractError {
  return new ContractError(errorCode, message);
}

function record(value: unknown, label: string): Obj {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw invalid(`${label} must be an object`);
  return value as Obj;
}

function validate(value: unknown, schema: unknown, label: string): Obj {
  const parsed = record(value, label);
  if (!validator(schema)(parsed)) throw invalid(`${label} validation failed`);
  return parsed;
}

function clone<T>(value: T): T {
  return structuredClone(value);
}

function without(value: Obj, ...keys: string[]): Obj {
  return Object.fromEntries(Object.entries(value).filter(([key]) => !keys.includes(key)));
}

function digest(domain: string, value: unknown): string {
  const canonical = canonicalize(value);
  const input = new Uint8Array(domain.length + 1 + canonical.length);
  input.set(utf8ToBytes(domain), 0);
  input[domain.length] = 0;
  input.set(canonical, domain.length + 1);
  return `sha256:${bytesToHex(sha256(input))}`;
}

function sameValue(left: unknown, right: unknown): boolean {
  return Buffer.from(canonicalize(left)).equals(Buffer.from(canonicalize(right)));
}

function material(value: unknown): FenceApprovalMaterial {
  const canonical = canonicalize(value);
  return { canonical, digest: `sha256:${bytesToHex(sha256(canonical))}`, value: clone(value) };
}

function time(value: unknown, label: string): number {
  if (typeof value !== "string" || !/^(?!0000)\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)) {
    throw invalid(`${label} must be canonical UTC time`);
  }
  const parsed = Date.parse(value);
  if (!Number.isFinite(parsed)) throw invalid(`${label} is invalid`);
  return parsed;
}

function revision(value: unknown, label: string): bigint {
  if (typeof value !== "string" || !/^(0|[1-9][0-9]{0,19})$/.test(value)) throw invalid(`${label} is not a revision`);
  const parsed = BigInt(value);
  if (parsed > 18446744073709551615n) throw invalid(`${label} exceeds uint64`);
  return parsed;
}

function nonce(value: unknown, label = "nonce"): void {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value)) throw invalid(`${label} is invalid base64url`);
  const decoded = Buffer.from(value, "base64url");
  if (decoded.length < 16 || decoded.length > 32) throw invalid(`${label} must contain 16..32 bytes`);
}

function assertDigest(value: Obj, domain: string, field: string): void {
  if (value[field] !== digest(domain, without(value, field, "signatures", "content_signatures"))) {
    throw invalid(`${field} does not match the closed digest preimage`, "integrity_error");
  }
}

function seal(value: Obj, domain: string, field: string, signer?: (payload: Uint8Array, domain: string) => string): Obj {
  if (signer === undefined) throw invalid("a signer is required to re-sign a mutated signed object");
  const result = without(value, field, "signatures");
  result[field] = digest(domain, result);
  result.signatures = [signer(canonicalize(result), domain)];
  return result;
}

export function approvalOperationDigest(value: unknown): string {
  const parsed = validate(value, approvalOperationSchema, "ApprovalOperation");
  return digest(APPROVAL_OPERATION_DOMAIN, parsed);
}

export function deriveApprovalRequestScope(input: Obj): Readonly<{ scope: Obj; digest: string }> {
  const target = clone(validate(input.target_scope, authorizationScopeSchema, "AuthorizationScope"));
  const targetAction = record(input.target_effective_action, "target_effective_action");
  const requestAction = record(input.approval_request_effective_action, "approval_request_effective_action");
  if (targetAction.effective_category !== "CRITICAL_APPROVAL" || requestAction.effective_category !== "FRESH_SENSITIVE") {
    throw invalid("application scope requires CRITICAL target and FRESH request action");
  }
  if (targetAction.action !== target.action || requestAction.resource_type !== targetAction.resource_type) {
    throw invalid("application action or resource type changes the target");
  }
  const targetProjection = target.field_projection;
  const targetFields = targetProjection === null ? null : record(targetProjection, "target.field_projection").fields as string[];
  const requested = record(targetAction.approval_request_field_projection, "approval_request_field_projection");
  const requestFields = requested.fields as string[];
  const targetScopeDigest = digest(AUTHORIZATION_SCOPE_DOMAIN, target);
  const operationDigest = digest(APPROVAL_OPERATION_DOMAIN, input.approval_operation);
  const operationBody = {
    target_scope_digest: targetScopeDigest,
    approval_request_action: requestAction.action,
    approval_operation_digest: operationDigest,
  };
  const deadline = Math.min(time(target.not_after, "target.not_after"), time(input.case_deadline, "case_deadline"));
  const scope = clone(target);
  scope.action = requestAction.action;
  scope.field_projection = { fields: [...requestFields].sort() };
  scope.field_projection_digest = digest(FIELD_PROJECTION_DOMAIN, scope.field_projection);
  scope.effective_freshness_class = "FRESH_SENSITIVE";
  scope.approval_required = false;
  scope.not_after = new Date(deadline).toISOString();
  scope.operation_digest = digest(APPROVAL_REQUEST_OPERATION_DOMAIN, operationBody);
  scope.request_payload_digest = digest(APPROVAL_REQUEST_PAYLOAD_DOMAIN, input.approval_operation);
  // Exercise the S02 derivation too so target projection narrowing cannot be
  // skipped by the TypeScript adapter.
  deriveApprovalRequest({
    targetScopeDigest,
    approvalRequestAction: String(requestAction.action),
    approvalOperation: input.approval_operation,
    targetFieldProjection: targetFields,
    approvalRequestFieldProjection: requestFields,
  });
  return { scope, digest: digest(AUTHORIZATION_SCOPE_DOMAIN, scope) };
}

export function validateApprovalCase(value: unknown): Obj {
  const item = clone(validate(value, approvalCaseSchema, "ApprovalCase"));
  const binding = record(item.binding, "binding");
  if (binding.tenant_id === null || binding.caller_id === null) throw invalid("ApprovalCase needs tenant and caller");
  if (item.approval_operation_digest !== approvalOperationDigest(binding)) throw invalid("ApprovalCase operation digest mismatch", "integrity_error");
  const created = time(item.created_at, "created_at"), updated = time(item.updated_at, "updated_at"), expires = time(item.expires_at, "expires_at");
  if (updated < created || expires < updated || expires > created + 30 * 24 * 60 * 60 * 1000) throw invalid("ApprovalCase time window is invalid");
  if (!Array.isArray(item.approvals) || item.approvals.length > Number(item.required_approvals)) throw invalid("ApprovalCase decisions exceed the requirement");
  assertDigest(item, APPROVAL_CASE_DOMAIN, "case_digest");
  return item;
}

export function validateApprovalGrant(value: unknown): Obj {
  const item = clone(validate(value, approvalGrantSchema, "ApprovalGrant"));
  const binding = record(item.binding, "binding");
  if (binding.tenant_id === null || binding.caller_id === null) throw invalid("ApprovalGrant needs tenant and caller");
  const approvers = item.approver_principal_digests as unknown[];
  if (approvers.length !== new Set(approvers).size) throw invalid("approver principal digests must be distinct");
  if (item.remaining_uses !== 1 - (item.issued_permit_count as number)) throw invalid("Grant uses disagree");
  if (item.state === "ACTIVE" && (item.issued_permit_count !== 0 || item.remaining_uses !== 1)) throw invalid("ACTIVE Grant must be unused", "grant_invalid");
  if (item.state === "EXHAUSTED" && (item.issued_permit_count !== 1 || item.remaining_uses !== 0)) throw invalid("EXHAUSTED Grant must be consumed", "grant_invalid");
  if ((item.state === "REVOKED") !== (item.revoked_at !== null)) throw invalid("revoked_at must be present only for REVOKED", "grant_invalid");
  if ((item.state === "REVOKED") !== (item.revocation_revision !== null)) throw invalid("revocation_revision must be present only for REVOKED", "grant_invalid");
  if (time(item.expires_at, "expires_at") < time(item.not_before, "not_before")) throw invalid("Grant expires before not_before", "grant_invalid");
  assertDigest(item, APPROVAL_GRANT_DOMAIN, "grant_digest");
  return item;
}

export function validateExecutionPermit(value: unknown): Obj {
  const item = clone(validate(value, executionPermitSchema, "ExecutionPermit"));
  if (Object.hasOwn(item, "scope_digest")) throw invalid("ExecutionPermit must not serialize scope_digest", "integrity_error");
  nonce(item.use_nonce, "use_nonce");
  const issued = time(item.issued_at, "issued_at"), expires = time(item.expires_at, "expires_at");
  if (expires <= issued || expires - issued > 5000) throw invalid("ExecutionPermit expiry exceeds five seconds");
  assertDigest(item, EXECUTION_PERMIT_DOMAIN, "permit_digest");
  return item;
}

export function validatePermitConsumption(value: unknown): Obj {
  const item = clone(validate(value, permitConsumptionSchema, "PermitConsumption"));
  const state = item.consumption_state;
  const outcome = item.business_outcome;
  const valid = state === "REGISTERED" || state === "SEND_STARTED" ? outcome === null :
    state === "SENT" ? outcome === "SUCCEEDED" || outcome === "FAILED" : outcome === "UNKNOWN";
  if (!valid) throw invalid("consumption state and outcome disagree");
  if ((item.send_owner_id === null) !== (state === "REGISTERED")) throw invalid("send owner disagrees with state");
  const required = state === "REGISTERED" ? [true, false, false] : state === "SEND_STARTED" ? [true, true, false] : [true, true, true];
  const actual = [item.registered_at !== null, item.send_started_at !== null, item.outcome_recorded_at !== null];
  if (!required.every((value, index) => value === actual[index])) throw invalid("PermitConsumption timestamps disagree with state");
  return item;
}

function emptyState(value: unknown): Obj {
  const state = value === undefined || value === null ? {} : clone(record(value, "state"));
  for (const key of ["cases", "grants", "permits", "responses", "case_idempotency", "permit_issue_records", "permit_operation_index", "callbacks", "callback_sequences", "used_fence_nonces", "current_fences", "permit_revocations", "consumptions"]) {
    const current = state[key];
    if (current === undefined) state[key] = {};
    else record(current, `state.${key}`);
  }
  return state;
}

function runTransaction(original: unknown, action: (state: Obj) => Obj): FenceApprovalMaterial {
  const state = emptyState(original);
  const staged = clone(state);
  const result = action(staged);
  return material({ ...result, state: staged, state_digest: digest(RESULT_DOMAIN, staged) });
}

export function createApprovalCase(stateValue: unknown, input: Obj): FenceApprovalMaterial {
  const item = validateApprovalCase(input.case);
  if ((input.application_mode ?? "APPROVAL_REQUEST") !== "APPROVAL_REQUEST" || input.application_authorized !== true) throw invalid("Case creation needs a permitted APPROVAL_REQUEST", "forbidden");
  if ((input.application_grant ?? null) !== null || (input.application_permit ?? null) !== null) throw invalid("application mode cannot carry Grant or Permit", "forbidden");
  if (item.state !== "PENDING" || (item.approvals as unknown[]).length !== 0) throw invalid("new Case must be PENDING");
  const binding = record(item.binding, "binding");
  const owner = `${String(binding.tenant_id)}\u0000${String(binding.caller_id)}\u0000${CASE_CREATE_OPERATION}\u0000${String(item.idempotency_key)}`;
  return runTransaction(stateValue, (staged) => {
    const records = record(staged.case_idempotency, "case_idempotency");
    const prior = records[owner];
    if (prior !== undefined) {
      const row = record(prior, "idempotency record");
      if (row.application_digest === input.application_digest && row.approval_operation_digest === item.approval_operation_digest) {
        return { status: "REPLAY", case: record(staged.cases, "cases")[String(row.case_id)] };
      }
      throw invalid("case idempotency key has a different application", "idempotency_conflict");
    }
    const cases = record(staged.cases, "cases");
    if (cases[String(item.case_id)] !== undefined) throw invalid("case_id already exists", "integrity_error");
    cases[String(item.case_id)] = item;
    records[owner] = { application_digest: input.application_digest, approval_operation_digest: item.approval_operation_digest, case_id: item.case_id };
    return { status: "CREATED", case: item };
  });
}

export function appendApprovalDecision(caseValue: unknown, decisionValue: unknown, input: Obj): Obj {
  const current = validateApprovalCase(caseValue);
  const decision = validate(decisionValue, approvalDecisionSchema, "ApprovalDecision");
  if (current.state !== "PENDING" && current.state !== "PARTIALLY_APPROVED") throw invalid("Case cannot accept another decision", "forbidden");
  const binding = record(current.binding, "binding");
  if (decision.approver_principal_digest === binding.principal_digest || decision.approver_user_id === input.applicant_user_id || decision.approver_membership_id === input.applicant_membership_id) {
    throw invalid("applicant cannot approve their own request", "forbidden");
  }
  if (time(input.effective_now, "effective_now") >= time(current.expires_at, "expires_at")) throw invalid("Case is expired", "forbidden");
  const approvals = [...(current.approvals as Obj[]), decision];
  for (const old of current.approvals as Obj[]) {
    if (old.decision_id === decision.decision_id) throw invalid("decision replay", "integrity_error");
    if (old.approver_principal_digest === decision.approver_principal_digest || old.approver_user_id === decision.approver_user_id || old.approver_membership_id === decision.approver_membership_id) throw invalid("same approver counted twice", "forbidden");
  }
  const updated = clone(current);
  updated.approvals = approvals;
  updated.state = decision.decision === "REJECT" ? "REJECTED" : approvals.filter((row) => row.decision === "APPROVE").length >= Number(current.required_approvals) ? "APPROVED" : "PARTIALLY_APPROVED";
  updated.case_revision = String(revision(current.case_revision, "case_revision") + 1n);
  updated.updated_at = input.effective_now;
  const signer = typeof input.signer === "function" ? input.signer as (payload: Uint8Array, domain: string) => string : undefined;
  return validateApprovalCase(seal(updated, APPROVAL_CASE_DOMAIN, "case_digest", signer));
}

export function applyApprovalCallback(stateValue: unknown, input: Obj): FenceApprovalMaterial {
  const callback = clone(validate(input.callback, approvalCallbackSchema, "ApprovalCallback"));
  assertDigest(callback, APPROVAL_CALLBACK_DOMAIN, "callback_digest");
  const current = validateApprovalCase(input.case);
  if (callback.case_id !== current.case_id || callback.flowable_execution_id !== current.flowable_execution_id) throw invalid("callback does not bind Case", "context_mismatch");
  const callbackKey = `${String(callback.source)}\u0000${String(callback.flowable_execution_id)}\u0000${String(callback.callback_id)}`;
  const sequenceKey = `${String(callback.source)}\u0000${String(callback.flowable_execution_id)}`;
  return runTransaction(stateValue, (staged) => {
    const callbacks = record(staged.callbacks, "callbacks");
    const prior = callbacks[callbackKey];
    if (prior !== undefined) {
      if (record(prior, "callback").callback_digest === callback.callback_digest) return { status: "REPLAY", case: record(staged.cases, "cases")[String(current.case_id)] ?? current };
      return { status: "QUARANTINED", case: { ...current, state: "QUARANTINED" } };
    }
    const sequences = record(staged.callback_sequences, "callback_sequences");
    if (revision(callback.sequence, "sequence") <= BigInt(Number(sequences[sequenceKey] ?? 0))) throw invalid("callback sequence regressed", "revision_conflict");
    let updated = current;
    if (callback.command === "APPROVE" || callback.command === "REJECT") {
      const decision = { decision_id: input.decision_id, approver_principal_digest: callback.approver_principal_digest, approver_user_id: callback.approver_user_id, approver_membership_id: callback.approver_membership_id, decision: callback.command, decided_at: callback.occurred_at, identity_revision: record(current.binding, "binding").identity_revision, reason_code: callback.reason_code };
      updated = appendApprovalDecision(current, decision, input);
    } else {
      updated = clone(current);
      updated.state = callback.command === "CANCEL" ? "CANCELLED" : "EXPIRED";
      updated.case_revision = String(revision(current.case_revision, "case_revision") + 1n);
      updated.updated_at = input.effective_now;
      const signer = typeof input.signer === "function" ? input.signer as (payload: Uint8Array, domain: string) => string : undefined;
      updated = validateApprovalCase(seal(updated, APPROVAL_CASE_DOMAIN, "case_digest", signer));
    }
    record(staged.cases, "cases")[String(current.case_id)] = updated;
    callbacks[callbackKey] = { callback_digest: callback.callback_digest, case_revision: updated.case_revision };
    sequences[sequenceKey] = Number(revision(callback.sequence, "sequence"));
    return { status: "ACCEPTED", case: updated };
  });
}

export function executionPermitLogicalDigest(requestValue: unknown, input: Obj): string {
  const request = validate(requestValue, executionPermitRequestSchema, "ExecutionPermitRequest");
  const logical = { schema: "omni.foundation.execution-permit-request.v1", contract_version: "1.0", tenant_id: input.tenant_id, caller_id: input.caller_id, workload_id: input.workload_id, grant_id: request.grant_id, principal_digest: request.principal_digest, authorization_scope: request.authorization_scope, idempotency_key: input.idempotency_key };
  const actual = digest(EXECUTION_PERMIT_REQUEST_DOMAIN, logical);
  if (request.logical_operation_digest !== actual) throw invalid("logical operation digest mismatch", "integrity_error");
  return actual;
}

function validatePermitResponse(value: unknown): Obj {
  const response = clone(validate(value, executionPermitResponseSchema, "ExecutionPermitResponse"));
  const permit = validateExecutionPermit(response.execution_permit), grant = validateApprovalGrant(response.approval_grant);
  if (grant.state !== "EXHAUSTED" || permit.grant_digest !== grant.grant_digest) throw invalid("Permit must bind consumed Grant", "integrity_error");
  assertDigest(response, EXECUTION_PERMIT_RESPONSE_DOMAIN, "response_digest");
  return response;
}

function validateCurrentGrant(value: unknown, effectiveNow: string, allowedStates: readonly string[]): Obj {
  const grant = validateApprovalGrant(value);
  if (!allowedStates.includes(String(grant.state))) throw invalid("Grant state is not allowed", "grant_invalid");
  const now = time(effectiveNow, "effective_now");
  if (now < time(grant.not_before, "grant.not_before") || now >= time(grant.expires_at, "grant.expires_at")) throw invalid("Grant is not current", "grant_invalid");
  return grant;
}

function validatePermitFenceProgression(proof: Obj, permit: Obj): void {
  const proofEpoch = revision(proof.fence_epoch, "proof.fence_epoch"), permitEpoch = revision(permit.fence_epoch, "permit.fence_epoch");
  if (proofEpoch < permitEpoch || (proofEpoch === permitEpoch && proof.fence_state_digest !== permit.fence_state_digest)) {
    throw invalid("fence proof regresses or conflicts with Permit fence", "integrity_error");
  }
}

function validatePermitFenceProof(proofValue: unknown, request: Obj, effectiveNow: string): Readonly<{ proof: Obj; grant: Obj }> {
  const proof = clone(validate(proofValue, fenceResponseSchema, "FenceResponse"));
  for (const forbiddenField of ["effect", "deny_code", "matched_rule_ids", "policy_attestation"]) {
    if (Object.hasOwn(proof, forbiddenField)) throw invalid("fence proof contains forbidden decision fields", "integrity_error");
  }
  const now = time(effectiveNow, "effective_now"), issued = time(proof.issued_at, "proof.issued_at"), validUntil = time(proof.valid_until, "proof.valid_until");
  if (issued > now || now >= validUntil || validUntil - issued > 5000) throw invalid("Permit fence proof is not current", "snapshot_stale");
  assertDigest(proof, FENCE_RESPONSE_DOMAIN, "response_digest");
  const attestation = record(proof.fence_attestation, "fence_attestation");
  assertDigest(attestation, FENCE_ATTESTATION_DOMAIN, "attestation_digest");
  if (proof.fence_state_digest !== fenceStateDigest(proof)) throw invalid("fence proof state digest mismatch", "integrity_error");
  const components = record(attestation.component_digests, "component_digests");
  if (components.policy_bundle_digest !== record(proof.policy_bundle, "policy_bundle").content_digest
    || components.trust_bundle_digest !== record(proof.trust_bundle, "trust_bundle").content_digest
    || components.identity_facts_digest !== digest(FENCE_IDENTITY_FACTS_DOMAIN, proof.identity_facts)
    || components.revocation_page_digest !== record(proof.revocation_page, "revocation_page").page_digest
    || components.registration_facts_digest !== digest(REGISTRATION_FACTS_DOMAIN, proof.registration_facts)) {
    throw invalid("fence proof component digest mismatch", "integrity_error");
  }
  const registration = record(proof.registration_facts, "registration_facts");
  if (record(registration.manifest, "manifest").state !== "ACTIVE" || record(registration.workload, "workload").state !== "ACTIVE") throw invalid("registration facts are not active", "forbidden");
  const grant = validateCurrentGrant(proof.approval_grant, effectiveNow, ["ACTIVE", "EXHAUSTED"]);
  if (request.grant_id !== grant.grant_id || request.grant_digest !== grant.grant_digest) throw invalid("request does not bind proof Grant", "context_mismatch");
  const binding = record(grant.binding, "binding");
  if (!sameValue(binding.authorization_scope, request.authorization_scope) || binding.principal_digest !== request.principal_digest) throw invalid("fence Grant is bound to another operation", "context_mismatch");
  if (proof.execution_permit !== null) {
    const permit = validateExecutionPermit(proof.execution_permit);
    if (now < time(permit.not_before, "permit.not_before") || now >= time(permit.expires_at, "permit.expires_at")) throw invalid("fence proof Permit is expired or not yet active", "snapshot_stale");
    if (permit.grant_id !== grant.grant_id || permit.grant_digest !== grant.grant_digest || !sameValue(permit.binding, grant.binding)) {
      throw invalid("fence proof Permit binding mismatch", "integrity_error");
    }
    validatePermitFenceProgression(proof, permit);
  }
  return { proof, grant };
}

export function validateExecutionPermitRequest(requestValue: unknown, input: Obj): Obj {
  const request = clone(validate(requestValue, executionPermitRequestSchema, "ExecutionPermitRequest"));
  nonce(request.nonce);
  executionPermitLogicalDigest(request, input);
  validatePermitFenceProof(request.fence_proof, request, String(input.effective_now ?? record(request.fence_proof, "fence_proof").issued_at));
  return request;
}

function rememberCurrentFence(staged: Obj, proof: Obj, permitId: string, permitDigest: string, grantDigest: string, operationDigest: string): void {
  record(staged.current_fences, "current_fences")[permitId] = {
    response_digest: proof.response_digest,
    fence_epoch: proof.fence_epoch,
    fence_state_digest: proof.fence_state_digest,
    issued_at: proof.issued_at,
    valid_until: proof.valid_until,
    operation_digest: operationDigest,
    grant_digest: grantDigest,
    permit_digest: permitDigest,
    revoked: false,
  };
}

export function issueOrRecoverExecutionPermit(stateValue: unknown, input: Obj): FenceApprovalMaterial {
  if (input.second_fence_verified !== true || input.second_fence_verified_for_scope !== true) throw invalid("Permit issuance needs second fresh fence", "snapshot_stale");
  const signer = typeof input.signer === "function" ? input.signer as (payload: Uint8Array, domain: string) => string : undefined;
  if (signer === undefined) throw invalid("Permit issuance needs an approval signer", "invalid_request");
  const request = validateExecutionPermitRequest(input.request, input);
  const logical = executionPermitLogicalDigest(request, input);
  const proof = record(request.fence_proof, "fence_proof");
  const boundGrant = record(proof.approval_grant, "fence approval_grant");
  const grantId = String(request.grant_id);
  const now = time(String(input.effective_now), "effective_now"), permitNotBefore = time(String(input.issued_at), "permit.not_before"), permitExpiresAt = time(String(input.expires_at), "permit.expires_at");
  if (now < permitNotBefore || now >= permitExpiresAt) throw invalid("Permit is not current at issuance", "snapshot_stale");
  const owner = `${String(input.tenant_id)}\u0000${String(input.caller_id)}\u0000${grantId}\u0000${String(input.idempotency_key)}`;
  const operationKey = `${String(input.tenant_id)}\u0000${String(input.caller_id)}\u0000${grantId}\u0000${String(record(request.authorization_scope, "scope").operation_digest)}`;
  return runTransaction(stateValue, (staged) => {
    const grants = record(staged.grants, "grants");
    if (grants[grantId] === undefined) throw invalid("Grant not found", "not_found");
    const currentGrant = validateCurrentGrant(grants[grantId], String(input.effective_now), ["ACTIVE", "EXHAUSTED"]);
    if (!sameValue(currentGrant.binding, boundGrant.binding)) throw invalid("Grant binding changed", "grant_invalid");
    const records = record(staged.permit_issue_records, "permit_issue_records");
    const prior = records[owner];
    if (prior !== undefined) {
      if (record(prior, "record").logical_operation_digest === logical) {
        const original = record(record(staged.responses, "responses")[owner], "original response");
        if (record(staged.permit_revocations, "permit_revocations")[String(record(prior, "record").permit_id)] !== undefined) throw invalid("Permit is revoked", "grant_invalid");
        const originalPermit = validateExecutionPermit(original.execution_permit);
        if (now < time(originalPermit.not_before, "permit.not_before") || now >= time(originalPermit.expires_at, "permit.expires_at")) throw invalid("Permit is expired or not yet active", "snapshot_stale");
        if (proof.execution_permit !== null) {
          const embeddedPermit = validateExecutionPermit(proof.execution_permit);
          if (embeddedPermit.permit_id !== originalPermit.permit_id || embeddedPermit.permit_digest !== originalPermit.permit_digest) throw invalid("recovery proof names a different Permit", "integrity_error");
        }
        validatePermitFenceProgression(proof, originalPermit);
        rememberCurrentFence(staged, proof, String(record(prior, "record").permit_id), String(record(original.execution_permit, "permit").permit_digest), String(record(original.approval_grant, "grant").grant_digest), String(record(request.authorization_scope, "scope").operation_digest));
        return { status: "RECOVERED", response: original };
      }
      throw invalid("same key has another logical operation", "idempotency_conflict");
    }
    if (record(staged.permit_operation_index, "index")[operationKey] !== undefined) throw invalid("Permit already exists", "idempotency_conflict");
    if (currentGrant.state !== "ACTIVE" || currentGrant.remaining_uses !== 1) throw invalid("Grant cannot issue another Permit", "grant_invalid");
    if (permitNotBefore < time(currentGrant.not_before, "grant.not_before") || permitExpiresAt > time(currentGrant.expires_at, "grant.expires_at")) throw invalid("Permit time window is not contained by its Grant", "grant_invalid");
    const grant = currentGrant;
    const consumed = seal({ ...grant, issued_permit_count: 1, remaining_uses: 0, state: "EXHAUSTED", approval_revision: String(revision(grant.approval_revision, "approval_revision") + 1n) }, APPROVAL_GRANT_DOMAIN, "grant_digest", signer);
    let permit = seal({ schema: "omni.foundation.execution-permit.v1", contract_version: "1.0", permit_id: input.permit_id, grant_id: grantId, grant_digest: consumed.grant_digest, binding: grant.binding, permit_use_index: 1, max_uses: 1, use_nonce: input.use_nonce, issued_at: input.issued_at, not_before: input.issued_at, expires_at: input.expires_at, fence_epoch: proof.fence_epoch, fence_state_digest: proof.fence_state_digest, fence_response_digest: proof.response_digest, permit_digest: "sha256:" + "0".repeat(64) }, EXECUTION_PERMIT_DOMAIN, "permit_digest", signer);
    permit = validateExecutionPermit(permit);
    let response = seal({ schema: "omni.foundation.execution-permit-response.v1", contract_version: "1.0", execution_permit: permit, approval_grant: consumed, logical_operation_digest: logical, idempotency_key: input.idempotency_key, response_digest: "sha256:" + "0".repeat(64) }, EXECUTION_PERMIT_RESPONSE_DOMAIN, "response_digest", signer);
    response = validatePermitResponse(response);
    grants[grantId] = consumed;
    record(staged.permits, "permits")[String(input.permit_id)] = permit;
    record(staged.responses, "responses")[owner] = response;
    records[owner] = { logical_operation_digest: logical, permit_id: input.permit_id, permit_digest: permit.permit_digest, consumed_grant_digest: consumed.grant_digest, response_digest: response.response_digest };
    record(staged.permit_operation_index, "index")[operationKey] = input.permit_id;
    rememberCurrentFence(staged, proof, String(input.permit_id), String(permit.permit_digest), String(consumed.grant_digest), String(record(request.authorization_scope, "scope").operation_digest));
    return { status: "ISSUED", response };
  });
}

export function discoverExecutionPermit(stateValue: unknown, input: Obj): FenceApprovalMaterial {
  const state = emptyState(stateValue);
  const grantId = String(input.grant_id), key = `${String(input.tenant_id)}\u0000${String(input.caller_id)}\u0000${grantId}\u0000${String(input.idempotency_key)}`;
  const grant = record(state.grants, "grants")[grantId];
  if (grant === undefined) throw invalid("Grant not found", "not_found");
  const issue = record(state.permit_issue_records, "permit_issue_records")[key] as Obj | undefined;
  const operationKey = `${String(input.tenant_id)}\u0000${String(input.caller_id)}\u0000${grantId}\u0000${String(input.operation_digest)}`;
  if (issue !== undefined && record(state.permit_operation_index, "permit_operation_index")[operationKey] !== issue.permit_id) {
    throw invalid("discovery key and operation disagree", "idempotency_conflict");
  }
  return material({ status: "DISCOVERED", approval_grant: grant, execution_permit: issue === undefined ? null : record(state.permits, "permits")[String(issue.permit_id)], read_only: true, state_digest: digest(RESULT_DOMAIN, state) });
}

export function registerPermitConsumption(stateValue: unknown, permitValue: unknown, consumptionValue: unknown): FenceApprovalMaterial {
  const permit = validateExecutionPermit(permitValue), consumption = validatePermitConsumption(consumptionValue);
  if (consumption.consumption_state !== "REGISTERED" || consumption.permit_id !== permit.permit_id || consumption.permit_digest !== permit.permit_digest) throw invalid("consumption must register the exact Permit", "integrity_error");
  if (consumption.send_attempt_count !== 0) throw invalid("new consumption must start with zero attempts");
  const binding = record(permit.binding, "binding");
  if (consumption.tenant_id !== binding.tenant_id || consumption.caller_id !== binding.caller_id || consumption.operation_digest !== record(binding.authorization_scope, "scope").operation_digest) throw invalid("consumption changes Permit binding", "context_mismatch");
  const registeredAt = time(consumption.registered_at, "registered_at");
  if (registeredAt < time(permit.not_before, "permit.not_before") || registeredAt >= time(permit.expires_at, "permit.expires_at")) throw invalid("Permit is not current at registration", "snapshot_stale");
  return runTransaction(stateValue, (staged) => {
    const known = record(staged.permits, "permits")[String(consumption.permit_id)];
    if (known === undefined || !sameValue(validateExecutionPermit(known), permit)) throw invalid("consumption refers to an unknown or changed Permit", "integrity_error");
    if (record(staged.permit_revocations, "permit_revocations")[String(permit.permit_id)] !== undefined) throw invalid("Permit is revoked", "grant_invalid");
    const grant = validateCurrentGrant(record(staged.grants, "grants")[String(permit.grant_id)], String(consumption.registered_at), ["EXHAUSTED"]);
    if (grant.grant_digest !== permit.grant_digest || !sameValue(grant.binding, permit.binding)) throw invalid("Permit does not bind consumed Grant", "grant_invalid");
    const table = record(staged.consumptions, "consumptions");
    if (table[String(consumption.permit_id)] !== undefined) throw invalid("Permit already registered", "forbidden");
    table[String(consumption.permit_id)] = consumption;
    return { status: "REGISTERED", consumption };
  });
}

function validateSendAuthorization(state: Obj, permitId: string, effectiveNow: string): Readonly<{ permit: Obj; grant: Obj; fence: Obj }> {
  const knownPermit = record(state.permits, "permits")[permitId];
  if (knownPermit === undefined) throw invalid("Permit is not managed by this state", "grant_invalid");
  const permit = validateExecutionPermit(knownPermit);
  const now = time(effectiveNow, "effective_now");
  if (now < time(permit.not_before, "permit.not_before") || now >= time(permit.expires_at, "permit.expires_at")) throw invalid("Permit is expired or not yet active", "snapshot_stale");
  if (record(state.permit_revocations, "permit_revocations")[permitId] !== undefined) throw invalid("Permit is revoked", "grant_invalid");
  const grantValue = record(state.grants, "grants")[String(permit.grant_id)];
  if (grantValue === undefined) throw invalid("Permit Grant is missing", "grant_invalid");
  const grant = validateCurrentGrant(grantValue, effectiveNow, ["EXHAUSTED"]);
  if (grant.grant_digest !== permit.grant_digest || !sameValue(grant.binding, permit.binding)) throw invalid("Permit no longer binds current Grant", "grant_invalid");
  const fenceValue = record(state.current_fences, "current_fences")[permitId];
  if (fenceValue === undefined) throw invalid("send requires a current verified fence", "snapshot_stale");
  const fence = record(fenceValue, "current fence");
  if (fence.revoked !== false) throw invalid("current fence is revoked", "snapshot_stale");
  if (now < time(fence.issued_at, "fence.issued_at") || now >= time(fence.valid_until, "fence.valid_until")) throw invalid("current fence is not valid at send", "snapshot_stale");
  const binding = record(permit.binding, "binding");
  const fenceEpoch = revision(fence.fence_epoch, "fence.fence_epoch"), permitEpoch = revision(permit.fence_epoch, "permit.fence_epoch");
  if (fence.operation_digest !== record(binding.authorization_scope, "scope").operation_digest
    || fence.grant_digest !== grant.grant_digest || fence.permit_digest !== permit.permit_digest
    || fenceEpoch < permitEpoch || (fenceEpoch === permitEpoch && fence.fence_state_digest !== permit.fence_state_digest)) {
    throw invalid("current fence does not bind this Permit and Grant", "integrity_error");
  }
  return { permit, grant, fence };
}

export function startPermitSend(stateValue: unknown, permitId: string, ownerId: string, effectiveNow: string): FenceApprovalMaterial {
  const state = emptyState(stateValue), current = validatePermitConsumption(record(state.consumptions, "consumptions")[permitId]);
  if (current.consumption_state !== "REGISTERED") throw invalid("SEND_STARTED CAS has no winner", "forbidden");
  validateSendAuthorization(state, permitId, effectiveNow);
  const now = time(effectiveNow, "effective_now");
  if (now < time(current.registered_at, "registered_at")) throw invalid("send start time precedes registration", "integrity_error");
  if (String(ownerId).trim() === "") throw invalid("send owner must be a stable id");
  const updated = validatePermitConsumption({ ...current, consumption_state: "SEND_STARTED", send_owner_id: String(ownerId).trim(), send_started_at: effectiveNow, send_attempt_count: 1 });
  return runTransaction(state, (staged) => { record(staged.consumptions, "consumptions")[permitId] = updated; return { status: "OWNER", consumption: updated }; });
}

export function recordPermitOutcome(stateValue: unknown, permitId: string, ownerId: string, outcome: string, effectiveNow: string, providerIdempotent = false, attempt = false): FenceApprovalMaterial {
  const state = emptyState(stateValue), current = validatePermitConsumption(record(state.consumptions, "consumptions")[permitId]);
  if (current.consumption_state !== "SEND_STARTED") throw invalid("only SEND_STARTED records outcomes", "forbidden");
  if (current.send_owner_id !== ownerId) throw invalid("only the bound send owner can record outcomes or retry", "forbidden");
  let updated = clone(current);
  if (attempt) {
    if (!providerIdempotent) throw invalid("non-idempotent provider cannot retry", "forbidden");
    if (Number(updated.send_attempt_count) >= MAX_SEND_ATTEMPTS) throw invalid("idempotent provider retry budget is exhausted", "forbidden");
    validateSendAuthorization(state, permitId, effectiveNow);
    if (time(effectiveNow, "effective_now") < time(current.send_started_at, "send_started_at")) throw invalid("retry time precedes SEND_STARTED", "integrity_error");
    updated.send_attempt_count = Number(updated.send_attempt_count) + 1;
  } else if (outcome === "SUCCEEDED" || outcome === "FAILED") {
    updated.consumption_state = "SENT"; updated.business_outcome = outcome; updated.outcome_recorded_at = effectiveNow;
  } else if (outcome === "UNKNOWN") {
    updated.consumption_state = "OUTCOME_UNKNOWN"; updated.business_outcome = "UNKNOWN"; updated.outcome_recorded_at = effectiveNow;
  } else throw invalid("invalid provider outcome");
  updated = validatePermitConsumption(updated);
  return runTransaction(stateValue, (staged) => { record(staged.consumptions, "consumptions")[permitId] = updated; return { status: attempt ? "ATTEMPT" : "COMPLETED", consumption: updated }; });
}

export function executeFenceApprovalOperation(operation: string, inputs: Obj): FenceApprovalMaterial {
  if (!(FENCE_APPROVAL_OPERATIONS as readonly string[]).includes(operation)) throw invalid(`unsupported fence/approval operation: ${operation}`);
  switch (operation) {
    case "approval_operation_digest": return { canonical: canonicalize(inputs.approval_operation), digest: approvalOperationDigest(inputs.approval_operation), value: inputs.approval_operation };
    case "approval_request_scope_derive": { const result = deriveApprovalRequestScope(inputs); return { canonical: canonicalize(result.scope), digest: result.digest, value: result.scope }; }
    case "approval_case_create": return createApprovalCase(inputs.state, inputs);
    case "approval_case_decide": return material(appendApprovalDecision(inputs.case, inputs.decision, inputs));
    case "approval_callback_apply": return applyApprovalCallback(inputs.state, inputs);
    case "approval_grant_revoke": {
      const current = validateApprovalGrant(inputs.grant);
      if (current.state === "REVOKED" || current.state === "EXPIRED") return material(current);
      const signer = typeof inputs.signer === "function" ? inputs.signer as (payload: Uint8Array, domain: string) => string : undefined;
      const revocationRevision = String(revision(current.approval_revision, "approval_revision") + 1n);
      const updated = validateApprovalGrant(seal({ ...current, state: "REVOKED", revoked_at: inputs.effective_now, revocation_revision: revocationRevision, approval_revision: revocationRevision }, APPROVAL_GRANT_DOMAIN, "grant_digest", signer));
      return material(updated);
    }
    case "execution_permit_logical_digest": { const value = executionPermitLogicalDigest(inputs.request, inputs); return { canonical: canonicalize({ logical_operation_digest: value }), digest: value, value }; }
    case "execution_permit_digest": {
      const parsed = validateExecutionPermit(inputs.permit);
      return { canonical: canonicalize(parsed), digest: String(parsed.permit_digest), value: parsed };
    }
    case "execution_permit_issue_or_recover": return issueOrRecoverExecutionPermit(inputs.state, inputs);
    case "execution_permit_discover": return discoverExecutionPermit(inputs.state, inputs);
    case "permit_consumption_register": return registerPermitConsumption(inputs.state, inputs.permit, inputs.consumption);
    case "permit_send_start": return startPermitSend(inputs.state, String(inputs.permit_id), String(inputs.owner_id), String(inputs.effective_now));
    case "permit_send_outcome": return recordPermitOutcome(inputs.state, String(inputs.permit_id), String(inputs.owner_id), String(inputs.outcome), String(inputs.effective_now), inputs.provider_idempotent === true, inputs.attempt === true);
    case "fence_state_digest": { const value = fenceStateDigest(inputs.response); return { canonical: canonicalize({ fence_state_digest: value }), digest: value, value }; }
    default: throw invalid("unsupported fence/approval operation");
  }
}

export function fenceStateDigest(value: unknown): string {
  const response = record(value, "FenceResponse");
  const facts = digest(FENCE_IDENTITY_FACTS_DOMAIN, record(response.identity_facts, "identity_facts"));
  const registration = digest(REGISTRATION_FACTS_DOMAIN, record(response.registration_facts, "registration_facts"));
  const grant = response.approval_grant === null ? null : record(response.approval_grant, "approval_grant");
  const permit = response.execution_permit === null ? null : record(response.execution_permit, "execution_permit");
  const head = record(response.snapshot_head, "snapshot_head");
  return digest(FENCE_STATE_DOMAIN, {
    snapshot_id: response.snapshot_id, snapshot_head_digest: head.head_digest,
    policy_bundle_digest: record(response.policy_bundle, "policy_bundle").content_digest,
    trust_bundle_digest: record(response.trust_bundle, "trust_bundle").content_digest,
    identity_facts_digest: facts, registration_facts_digest: registration,
    revocation_cursor: head.revocation_cursor,
    revocation_page_digest: record(response.revocation_page, "revocation_page").page_digest,
    grant_digest: grant?.grant_digest ?? null, permit_digest: permit?.permit_digest ?? null,
    fence_epoch: response.fence_epoch,
  });
}
