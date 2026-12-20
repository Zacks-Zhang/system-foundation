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
const FENCE_IDENTITY_FACTS_DOMAIN = "omni.foundation.fence-identity-facts.v1";
const FENCE_STATE_DOMAIN = "omni.foundation.fence-state.v1";
const REGISTRATION_FACTS_DOMAIN = "omni.foundation.registration-facts.v1";
const AUTHORIZATION_SCOPE_DOMAIN = "omni.foundation.authorization-scope.v1";
const APPROVAL_REQUEST_OPERATION_DOMAIN = "omni.foundation.approval-request-operation.v1";
const APPROVAL_REQUEST_PAYLOAD_DOMAIN = "omni.foundation.approval-request-payload.v1";
const FIELD_PROJECTION_DOMAIN = "omni.foundation.field-projection.v1";
const RESULT_DOMAIN = "omni.foundation.fence-approval-reference-result.v1";
const CASE_CREATE_OPERATION = "APPROVAL_CASE_CREATE";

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
  if (item.approval_operation_digest !== approvalOperationDigest(binding)) throw invalid("ApprovalCase operation digest mismatch", "integrity_error");
  time(item.created_at, "created_at"); time(item.updated_at, "updated_at"); time(item.expires_at, "expires_at");
  assertDigest(item, APPROVAL_CASE_DOMAIN, "case_digest");
  return item;
}

export function validateApprovalGrant(value: unknown): Obj {
  const item = clone(validate(value, approvalGrantSchema, "ApprovalGrant"));
  if (item.remaining_uses !== 1 - (item.issued_permit_count as number)) throw invalid("Grant uses disagree");
  if (item.state === "ACTIVE" && (item.issued_permit_count !== 0 || item.remaining_uses !== 1)) throw invalid("ACTIVE Grant must be unused", "grant_invalid");
  if (item.state === "EXHAUSTED" && (item.issued_permit_count !== 1 || item.remaining_uses !== 0)) throw invalid("EXHAUSTED Grant must be consumed", "grant_invalid");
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
  return item;
}

function emptyState(value: unknown): Obj {
  const state = value === undefined || value === null ? {} : clone(record(value, "state"));
  for (const key of ["cases", "grants", "permits", "responses", "case_idempotency", "permit_issue_records", "permit_operation_index", "callbacks", "callback_sequences", "used_fence_nonces", "consumptions"]) {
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

export function issueOrRecoverExecutionPermit(stateValue: unknown, input: Obj): FenceApprovalMaterial {
  if (input.second_fence_verified !== true || input.second_fence_verified_for_scope !== true) throw invalid("Permit issuance needs second fresh fence", "snapshot_stale");
  const signer = typeof input.signer === "function" ? input.signer as (payload: Uint8Array, domain: string) => string : undefined;
  if (signer === undefined) throw invalid("Permit issuance needs an approval signer", "invalid_request");
  const request = validate(input.request, executionPermitRequestSchema, "ExecutionPermitRequest");
  nonce(request.nonce);
  const logical = executionPermitLogicalDigest(request, input);
  if (time(input.effective_now, "effective_now") >= time(record(request.fence_proof, "fence_proof").valid_until, "fence valid_until")) throw invalid("fence proof expired", "snapshot_stale");
  const proof = record(request.fence_proof, "fence_proof");
  const boundGrant = record(proof.approval_grant, "fence approval_grant");
  const grantId = String(request.grant_id);
  const owner = `${String(input.tenant_id)}\u0000${String(input.caller_id)}\u0000${grantId}\u0000${String(input.idempotency_key)}`;
  const operationKey = `${String(input.tenant_id)}\u0000${String(input.caller_id)}\u0000${grantId}\u0000${String(record(request.authorization_scope, "scope").operation_digest)}`;
  return runTransaction(stateValue, (staged) => {
    const records = record(staged.permit_issue_records, "permit_issue_records");
    const prior = records[owner];
    if (prior !== undefined) {
      if (record(prior, "record").logical_operation_digest === logical) return { status: "RECOVERED", response: record(staged.responses, "responses")[owner] };
      throw invalid("same key has another logical operation", "idempotency_conflict");
    }
    if (record(staged.permit_operation_index, "index")[operationKey] !== undefined) throw invalid("Permit already exists", "idempotency_conflict");
    const grants = record(staged.grants, "grants"), grant = validateApprovalGrant(grants[grantId]);
    if (grant.state === "REVOKED" || grant.state === "EXPIRED") throw invalid("Grant invalid", "grant_invalid");
    if (grant.state !== "ACTIVE" || grant.remaining_uses !== 1) throw invalid("Grant cannot issue another Permit", "grant_invalid");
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
    return { status: "ISSUED", response };
  });
}

export function discoverExecutionPermit(stateValue: unknown, input: Obj): FenceApprovalMaterial {
  const state = emptyState(stateValue);
  const grantId = String(input.grant_id), key = `${String(input.tenant_id)}\u0000${String(input.caller_id)}\u0000${grantId}\u0000${String(input.idempotency_key)}`;
  const grant = record(state.grants, "grants")[grantId];
  if (grant === undefined) throw invalid("Grant not found", "not_found");
  const issue = record(state.permit_issue_records, "permit_issue_records")[key] as Obj | undefined;
  return material({ status: "DISCOVERED", approval_grant: grant, execution_permit: issue === undefined ? null : record(state.permits, "permits")[String(issue.permit_id)], read_only: true, state_digest: digest(RESULT_DOMAIN, state) });
}

export function registerPermitConsumption(stateValue: unknown, permitValue: unknown, consumptionValue: unknown): FenceApprovalMaterial {
  const permit = validateExecutionPermit(permitValue), consumption = validatePermitConsumption(consumptionValue);
  if (consumption.consumption_state !== "REGISTERED" || consumption.permit_id !== permit.permit_id || consumption.permit_digest !== permit.permit_digest) throw invalid("consumption must register the exact Permit", "integrity_error");
  return runTransaction(stateValue, (staged) => {
    const table = record(staged.consumptions, "consumptions");
    if (table[String(consumption.permit_id)] !== undefined) throw invalid("Permit already registered", "forbidden");
    table[String(consumption.permit_id)] = consumption;
    return { status: "REGISTERED", consumption };
  });
}

export function startPermitSend(stateValue: unknown, permitId: string, ownerId: string, effectiveNow: string): FenceApprovalMaterial {
  const state = emptyState(stateValue), current = validatePermitConsumption(record(state.consumptions, "consumptions")[permitId]);
  if (current.consumption_state !== "REGISTERED") throw invalid("SEND_STARTED CAS has no winner", "forbidden");
  const updated = validatePermitConsumption({ ...current, consumption_state: "SEND_STARTED", send_owner_id: ownerId, send_started_at: effectiveNow });
  return runTransaction(state, (staged) => { record(staged.consumptions, "consumptions")[permitId] = updated; return { status: "OWNER", consumption: updated }; });
}

export function recordPermitOutcome(stateValue: unknown, permitId: string, outcome: string, effectiveNow: string, providerIdempotent = false, attempt = false): FenceApprovalMaterial {
  const current = validatePermitConsumption(record(emptyState(stateValue).consumptions, "consumptions")[permitId]);
  if (current.consumption_state !== "SEND_STARTED") throw invalid("only SEND_STARTED records outcomes", "forbidden");
  let updated = clone(current);
  if (attempt) {
    if (!providerIdempotent) throw invalid("non-idempotent provider cannot retry", "forbidden");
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
    case "permit_send_outcome": return recordPermitOutcome(inputs.state, String(inputs.permit_id), String(inputs.outcome), String(inputs.effective_now), inputs.provider_idempotent === true, inputs.attempt === true);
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
