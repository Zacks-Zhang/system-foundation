/**
 * FS-03 language-neutral LocalPep evaluator (sdk-core, no Node API, no I/O).
 *
 * Evaluates the closed ``omni.foundation.local-pep-decision-input.v1`` input
 * shared with the Python SDK and returns the deterministic decision projection
 * or throws a stable ``ContractError`` code. Selection, OrgUnit, registration,
 * effective-risk and freshness checks are identical in Python and TypeScript;
 * the shared ``conformance/local_pep/vectors/decisions.json`` suite pins them.
 *
 * The frozen ``policy_decision`` operation cannot express PRINCIPAL_DIGEST,
 * MEMBERSHIP_ID, module_ids or STRING_SET resource attributes (DEC-034
 * D-FS03-03), so this evaluator reuses the frozen bundle validation and
 * expression helpers without changing the public policy operation.
 */

import { ContractError, invalidRequest } from "./errors.js";
import {
  DecisionEvaluationError,
  POLICY_BUNDLE_DOMAIN,
  baselineWidened,
  bundleRequiredFeatures,
  canonicalEqual,
  compositionDigestOf,
  conditionInstructions,
  decisionDataScopes,
  dependencyLayer,
  domainDigest,
  enforceBaselineRelations,
  enforceDataScopeRelations,
  enforceDecisionRuleFeatures,
  enforceDependencyScopes,
  evaluateExpression,
  intersectAllowProjections,
  manifestSetDigest,
  normalizeDecisionBaseline,
  normalizeDecisionRule,
  normalizeDescriptorVerified,
  normalizeEffectiveAction,
  rejectBundleRuleIdentities,
  rejectByteIdenticalDescriptors,
  rejectByteIdenticalRules,
  sortedRuleIds,
  sortCanonical,
  validatePolicyScope,
  validateSupportedFeatures,
  validateTypeMap,
  withinTimeWindow,
  type PolicyValueType,
  type TypeMap,
} from "./policy.js";

type RecordValue = Record<string, unknown>;

export const DECISION_INPUT_SCHEMA = "omni.foundation.local-pep-decision-input.v1";

export type LocalPepDecision =
  | "ALLOW"
  | "DENY"
  | "APPROVAL_REQUIRED";

export interface LocalPepDecisionResult {
  readonly decision: LocalPepDecision;
  readonly effective_category: string;
  readonly approval_required: boolean;
  readonly data_scopes: readonly RecordValue[];
  readonly field_projection: RecordValue | null;
  readonly matched_rule_ids: readonly string[];
  readonly reason_code: string | null;
  readonly freshness_bound_ms: number;
  readonly valid_until: string;
  readonly effective_deadline: string | null;
}

export interface LocalPepDecisionInput {
  readonly schema: typeof DECISION_INPUT_SCHEMA;
  readonly bundle: RecordValue;
  readonly type_map: RecordValue;
  readonly environment: RecordValue;
  readonly workload_id: string;
  readonly registration_snapshot: RecordValue;
  readonly effective_now: string;
  readonly authorization_baseline: RecordValue | null;
  readonly max_instructions: number;
  readonly max_duration_ms: number;
  readonly freshness: RecordValue;
}

const INPUT_FIELDS = new Set([
  "schema",
  "bundle",
  "type_map",
  "environment",
  "workload_id",
  "registration_snapshot",
  "effective_now",
  "authorization_baseline",
  "max_instructions",
  "max_duration_ms",
  "freshness",
]);
const ENVIRONMENT_FIELDS = new Set([
  "tenant",
  "caller",
  "actor",
  "request",
  "resource_attribute",
  "org_units",
]);
const FRESHNESS_FIELDS = new Set([
  "attestation_issued_at",
  "attestation_max_stale_ms",
  "bundle_max_stale_ms",
  "descriptor_effective_max_stale_ms",
  "valid_until",
  "scope_not_after",
]);
const VALID_UNTIL_FIELDS = ["attestation", "bundle", "trust", "identity"] as const;
const CATEGORY_CAP_MS: Readonly<Record<string, number>> = {
  LOCAL_READ: 300_000,
  LOCAL_WRITE: 60_000,
};
const FRESH_CATEGORIES: Readonly<Record<string, string>> = {
  FRESH_SENSITIVE: "fresh_facts_required",
  CRITICAL_APPROVAL: "approval_facts_required",
};
const FUTURE_SKEW_MS = 5_000;
const TIME_FORMAT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

function isRecord(value: unknown): value is RecordValue {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function exactKeys(value: RecordValue, expected: ReadonlySet<string>): boolean {
  const keys = Object.keys(value);
  return keys.length === expected.size && keys.every((key) => expected.has(key));
}

function timeMs(value: unknown, label: string): number {
  if (typeof value !== "string" || !TIME_FORMAT.test(value)) {
    throw invalidRequest(`${label} must use YYYY-MM-DDTHH:mm:ss.sssZ`);
  }
  const parsed = Date.parse(value);
  if (!Number.isFinite(parsed)) {
    throw invalidRequest(`${label} is outside the representable UTC calendar`);
  }
  if (new Date(parsed).toISOString() !== value) {
    throw invalidRequest(`${label} is not a canonical UTC millisecond time`);
  }
  return parsed;
}

function nonNegativeInteger(value: unknown, label: string): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 0) {
    throw invalidRequest(`${label} must be a non-negative integer`);
  }
  return value;
}

function deltaMs(later: string, earlier: string): number {
  return timeMs(later, "later") - timeMs(earlier, "earlier");
}

function validateInput(inputValue: unknown): LocalPepDecisionInput {
  if (!isRecord(inputValue) || !exactKeys(inputValue, INPUT_FIELDS)) {
    throw invalidRequest("local PEP decision input must be the closed schema object");
  }
  if (inputValue.schema !== DECISION_INPUT_SCHEMA) {
    throw invalidRequest("local PEP decision input schema is not recognised");
  }
  const environment = inputValue.environment;
  if (!isRecord(environment) || !exactKeys(environment, ENVIRONMENT_FIELDS)) {
    throw invalidRequest("environment must be the closed decision environment object");
  }
  const actor = environment.actor;
  if (!isRecord(actor)) throw invalidRequest("environment.actor must be an object");
  for (const field of ["user_id", "principal_digest", "membership_id", "membership_active", "org_unit_ids"]) {
    if (!Object.hasOwn(actor, field)) throw invalidRequest(`environment.actor is missing ${field}`);
  }
  if (actor.user_id !== null && typeof actor.user_id !== "string") {
    throw invalidRequest("environment.actor.user_id must be a string or null");
  }
  if (typeof actor.membership_active !== "boolean") {
    throw invalidRequest("environment.actor.membership_active must be boolean");
  }
  if (!Array.isArray(actor.org_unit_ids) || actor.org_unit_ids.some((item) => typeof item !== "string")) {
    throw invalidRequest("environment.actor.org_unit_ids must be a string array");
  }
  for (const field of ["principal_digest", "membership_id"] as const) {
    if (actor[field] !== null && typeof actor[field] !== "string") {
      throw invalidRequest(`environment.actor.${field} must be a string or null`);
    }
  }
  const tenant = environment.tenant;
  if (tenant !== null && (!isRecord(tenant) || typeof tenant.tenant_id !== "string")) {
    throw invalidRequest("environment.tenant must be null or carry tenant_id");
  }
  const caller = environment.caller;
  if (!isRecord(caller) || typeof caller.caller_id !== "string") {
    throw invalidRequest("environment.caller must carry caller_id");
  }
  const request = environment.request;
  if (!isRecord(request) || typeof request.action !== "string" || typeof request.resource_type !== "string") {
    throw invalidRequest("environment.request must carry action and resource_type");
  }
  const attributes = environment.resource_attribute;
  if (!isRecord(attributes)) throw invalidRequest("environment.resource_attribute must be a map");
  for (const item of Object.values(attributes)) {
    const scalar = item === null || ["string", "number", "boolean"].includes(typeof item);
    const stringSet = Array.isArray(item) && item.every((part) => typeof part === "string");
    if (!(scalar || stringSet)) {
      throw invalidRequest("environment.resource_attribute values must be JSON scalars or string arrays");
    }
  }
  const orgUnits = environment.org_units;
  if (!Array.isArray(orgUnits)) throw invalidRequest("environment.org_units must be an array");
  for (const unit of orgUnits) {
    if (!isRecord(unit)) throw invalidRequest("environment.org_units entries must be OrgUnitRecord objects");
    for (const field of ["tenant_id", "org_unit_id", "state", "not_before"]) {
      if (typeof unit[field] !== "string") {
        throw invalidRequest(`environment.org_units entry is missing ${field}`);
      }
    }
    const validUntil = Object.hasOwn(unit, "valid_until") ? unit.valid_until : unit.expires_at;
    if (typeof validUntil !== "string") {
      throw invalidRequest("environment.org_units entry is missing valid_until");
    }
  }
  const freshness = inputValue.freshness;
  if (!isRecord(freshness) || !exactKeys(freshness, FRESHNESS_FIELDS)) {
    throw invalidRequest("freshness must be the closed freshness boundary object");
  }
  const validUntil = freshness.valid_until;
  if (!isRecord(validUntil) || !exactKeys(validUntil, new Set(VALID_UNTIL_FIELDS))) {
    throw invalidRequest("freshness.valid_until must carry exactly the four material windows");
  }
  return inputValue as unknown as LocalPepDecisionInput;
}

interface OrgUnitRecord {
  tenant_id: string;
  org_unit_id: string;
  state: string;
  not_before: string;
  valid_until: string;
}

function orgUnitWindow(unit: RecordValue): string {
  const value = Object.hasOwn(unit, "valid_until") ? unit.valid_until : unit.expires_at;
  return value as string;
}

function selectorMatches(
  selector: RecordValue | null,
  environment: RecordValue,
  effectiveNow: string,
): boolean {
  if (selector === null) return true;
  const kind = selector.kind as string;
  const value = selector.value as string;
  const actor = environment.actor as RecordValue;
  if (kind === "USER_ID") return actor.user_id === value;
  if (kind === "PRINCIPAL_DIGEST") return actor.principal_digest !== null && actor.principal_digest === value;
  if (kind === "MEMBERSHIP_ID") {
    return actor.membership_active === true && actor.membership_id !== null && actor.membership_id === value;
  }
  if (kind === "ORG_UNIT_ID") {
    if (actor.membership_active !== true) return false;
    if (!(actor.org_unit_ids as string[]).includes(value)) return false;
    const tenant = environment.tenant as RecordValue | null;
    if (tenant === null) return false;
    for (const unit of environment.org_units as OrgUnitRecord[]) {
      if (
        unit.org_unit_id === value
        && unit.tenant_id === tenant.tenant_id
        && unit.state === "ACTIVE"
      ) {
        if (unit.not_before <= effectiveNow && effectiveNow < orgUnitWindow(unit as unknown as RecordValue)) {
          return true;
        }
      }
    }
    return false;
  }
  return false;
}

function ruleApplies(
  rule: RecordValue,
  environment: RecordValue,
  effectiveNow: string,
  moduleId: string | null,
): boolean {
  const request = environment.request as RecordValue;
  if (!(rule.actions as string[]).includes(request.action as string)) return false;
  if (!(rule.resource_types as string[]).includes(request.resource_type as string)) return false;
  const moduleIds = rule.module_ids as string[];
  if (moduleIds.length > 0) {
    if (moduleId === null || !moduleIds.includes(moduleId)) return false;
  }
  if (!withinTimeWindow(rule.not_before, rule.expires_at, effectiveNow)) return false;
  return selectorMatches(rule.principal_selector as RecordValue | null, environment, effectiveNow);
}

function evaluateRules(
  rules: readonly RecordValue[],
  environment: RecordValue,
  types: TypeMap,
  effectiveNow: string,
  moduleId: string | null,
  maxInstructions: number,
  maxDurationMs: number,
): { matched: RecordValue[]; error: string | null } {
  const applicable = rules.filter((rule) => ruleApplies(rule, environment, effectiveNow, moduleId));
  const matched: RecordValue[] = [];
  let firstError: string | null = null;
  let instructions = 0;
  const started = performance.now();
  for (const rule of applicable) {
    const conditions = rule.conditions as RecordValue | null;
    if (conditions === null) {
      matched.push(rule);
    } else {
      instructions += conditionInstructions(conditions);
      if (instructions > maxInstructions) {
        return { matched, error: "evaluation instruction budget exceeded" };
      }
      try {
        if (evaluateExpression(conditions, environment, types)) matched.push(rule);
      } catch (error) {
        if (!(error instanceof DecisionEvaluationError)) throw error;
        if (firstError === null) firstError = error.message;
      }
    }
    if (performance.now() - started > maxDurationMs) {
      return { matched, error: "evaluation duration budget exceeded" };
    }
  }
  if (performance.now() - started > maxDurationMs) {
    firstError = "evaluation duration budget exceeded";
  }
  return { matched, error: firstError };
}

function registrationState(
  registration: unknown,
  workloadId: string,
  manifestDigest: string,
): { active: boolean; moduleId: string | null } {
  if (!isRecord(registration)) throw integrityError("registration_snapshot must be an object");
  const entries = registration.entries;
  if (!Array.isArray(entries)) throw integrityError("registration_snapshot.entries must be an array");
  const expectedManifestId = `manifest-${manifestDigest.slice(7)}`;
  let manifestEntry: RecordValue | null = null;
  let workloadEntry: RecordValue | null = null;
  for (const entry of entries) {
    if (!isRecord(entry)) throw integrityError("registration_snapshot entries must be objects");
    if (entry.subject_type === "MANIFEST" && entry.subject_digest === manifestDigest) {
      if (manifestEntry !== null) throw integrityError("registration_snapshot contains duplicate Manifest entries");
      manifestEntry = entry;
    }
    if (entry.subject_type === "WORKLOAD" && entry.subject_id === workloadId) {
      if (workloadEntry !== null) throw integrityError("registration_snapshot contains duplicate WORKLOAD entries");
      workloadEntry = entry;
    }
  }
  if (
    manifestEntry === null
    || manifestEntry.subject_id !== expectedManifestId
    || manifestEntry.state !== "ACTIVE"
    || !isRecord(manifestEntry.descriptor)
    || manifestEntry.descriptor.manifest_digest !== manifestDigest
  ) {
    return { active: false, moduleId: null };
  }
  const moduleId = manifestEntry.descriptor.module_id;
  const resolvedModule = typeof moduleId === "string" ? moduleId : null;
  const workloadActive = workloadEntry !== null
    && workloadEntry.state === "ACTIVE"
    && isRecord(workloadEntry.descriptor)
    && workloadEntry.descriptor.workload_id === workloadId;
  return { active: workloadActive, moduleId: resolvedModule };
}

function integrityError(message: string): ContractError {
  return new ContractError("integrity_error", message);
}

interface NormalizedDecisionBundle {
  readonly rules: RecordValue[];
  readonly descriptors: RecordValue[];
}

// Frozen decision bundle validation sequence (policy.ts executePolicyDecision),
// shared by evaluateLocalPepDecision and validateLocalPepBundleBindings. It
// mirrors the Python _validate_decision_bundle used at FS-03 acceptance.
function normalizeDecisionBundle(
  bundleValue: RecordValue,
  types: Record<string, PolicyValueType>,
  baseline: { value: RecordValue; normalized: ReturnType<typeof normalizeDecisionBaseline> } | null,
): NormalizedDecisionBundle {
  const scope = validatePolicyScope(bundleValue.scope);
  const inputDependencies = bundleValue.policy_dependencies as RecordValue[];
  for (const dependency of inputDependencies) validatePolicyScope(dependency.scope);
  const normalizedRules = (bundleValue.rules as RecordValue[]).map((rule) => normalizeDecisionRule(rule, types));
  const rules = normalizedRules.map((entry) => entry.rule);
  rejectByteIdenticalRules(rules);
  const inputDescriptors = bundleValue.effective_actions as RecordValue[];
  const descriptors = inputDescriptors.map((descriptor) => normalizeEffectiveAction(descriptor));
  rejectByteIdenticalDescriptors(descriptors);
  const dependencies = dependencyLayer(inputDependencies, scope);
  const orderedRules = sortCanonical(rules);
  enforceDependencyScopes(orderedRules, dependencies);
  if (
    bundleValue.composition_digest !== compositionDigestOf(
      dependencies,
      bundleValue.rbac_compiler_owner,
      bundleValue.rbac_compiler_revision,
      bundleValue.rbac_compiler_version,
      scope,
    )
  ) {
    throw integrityError("composition_digest does not match its preimage");
  }
  for (const entry of normalizedRules) {
    if (entry.rule.data_scope !== null) {
      enforceDataScopeRelations(entry.rule.data_scope as RecordValue, entry.derived as Set<string>);
    }
  }
  const orderedDescriptors = sortCanonical(descriptors.map((descriptor) => normalizeDescriptorVerified(descriptor)));
  if (bundleValue.manifest_set_digest !== manifestSetDigest(orderedRules, orderedDescriptors)) {
    throw integrityError("manifest_set_digest does not match the referenced action set");
  }
  const requiredFeatures = bundleRequiredFeatures(orderedRules, orderedDescriptors);
  const normalizedBundle: RecordValue = {
    ...structuredClone(bundleValue),
    scope,
    policy_dependencies: dependencies,
    rules: orderedRules,
    effective_actions: orderedDescriptors,
    required_features: requiredFeatures,
  };
  const body = structuredClone(normalizedBundle);
  delete body.content_digest;
  delete body.content_signatures;
  if (bundleValue.content_digest !== domainDigest(POLICY_BUNDLE_DOMAIN, body)) {
    throw integrityError("content_digest does not match the bundle body");
  }
  if (baseline !== null) enforceBaselineRelations(baseline.value, baseline.normalized);
  rejectBundleRuleIdentities(rules);
  if (new Set(inputDescriptors.map((descriptor) => descriptor.action)).size !== inputDescriptors.length) {
    throw integrityError("PolicyBundle effective_actions contain duplicate actions");
  }
  for (const rule of orderedRules) enforceDecisionRuleFeatures(rule);
  if (!canonicalEqual(sortCanonical(bundleValue.required_features as string[]), requiredFeatures)) {
    throw integrityError("bundle required_features do not match rule and action semantics");
  }
  if (!((bundleValue.not_before as string) < (bundleValue.valid_until as string))) {
    throw integrityError("PolicyBundle time window is empty");
  }
  for (const rule of orderedRules) {
    if (rule.not_before !== null && (rule.not_before as string) < (bundleValue.not_before as string)) {
      throw integrityError("rule not_before is earlier than the bundle window");
    }
    if (rule.expires_at !== null && (rule.expires_at as string) > (bundleValue.valid_until as string)) {
      throw integrityError("rule expires_at is later than the bundle window");
    }
  }
  return { rules: orderedRules, descriptors: orderedDescriptors };
}

// Pure type-bound PolicyBundle validation for the FS-03 acceptance flow (T17 /
// plan 5.2 step 6). It runs the same frozen bundle normalization as
// evaluateLocalPepDecision with a bundle-wide resource_attribute_type_map and
// throws the same stable ContractError codes; no decision is produced.
export function validateLocalPepBundleBindings(
  bundleValue: unknown,
  typeMapValue: unknown,
  requestAction: unknown,
): void {
  if (!isRecord(bundleValue)) throw invalidRequest("bundle must be a PolicyBundle object");
  if (typeof requestAction !== "string") throw invalidRequest("request_action must be a string");
  const types = validateTypeMap(typeMapValue);
  const { descriptors } = normalizeDecisionBundle(bundleValue, types, null);
  if (!descriptors.some((descriptor) => descriptor.action === requestAction)) {
    throw integrityError("request action has no EffectiveActionDescriptor");
  }
}

export function evaluateLocalPepDecision(inputValue: unknown): LocalPepDecisionResult {
  const data = validateInput(inputValue);
  const bundleValue = data.bundle;
  if (!isRecord(bundleValue)) throw invalidRequest("bundle must be a PolicyBundle object");
  const environment = structuredClone(data.environment) as RecordValue;
  const effectiveNow = data.effective_now;
  timeMs(effectiveNow, "effective_now");
  const types = validateTypeMap(data.type_map);
  const workloadId = data.workload_id;
  if (typeof workloadId !== "string") throw invalidRequest("workload_id must be a string");
  const registration = data.registration_snapshot;
  const maxInstructions = data.max_instructions;
  if (
    typeof maxInstructions !== "number"
    || !Number.isInteger(maxInstructions)
    || maxInstructions < 1
    || maxInstructions > 4096
  ) {
    throw invalidRequest("max_instructions must be an integer in 1..4096");
  }
  const maxDurationMs = data.max_duration_ms;
  if (
    typeof maxDurationMs !== "number"
    || !Number.isFinite(maxDurationMs)
    || maxDurationMs <= 0
    || maxDurationMs > 100
  ) {
    throw invalidRequest("max_duration_ms must be a finite number in (0, 100]");
  }

  const freshness = data.freshness as RecordValue;
  for (const label of ["attestation_max_stale_ms", "bundle_max_stale_ms", "descriptor_effective_max_stale_ms"]) {
    nonNegativeInteger(freshness[label], label);
  }
  const issuedAt = freshness.attestation_issued_at as string;
  timeMs(issuedAt, "freshness.attestation_issued_at");
  const validUntilRecord = freshness.valid_until as RecordValue;
  const validUntil: Record<string, string> = {};
  for (const key of VALID_UNTIL_FIELDS) {
    validUntil[key] = validUntilRecord[key] as string;
    timeMs(validUntil[key], `freshness.valid_until.${key}`);
  }
  const scopeNotAfter = freshness.scope_not_after;
  if (scopeNotAfter !== null) timeMs(scopeNotAfter, "freshness.scope_not_after");

  validateSupportedFeatures(bundleValue.required_features as string[], "bundle required_features");
  for (const rule of bundleValue.rules as RecordValue[]) {
    validateSupportedFeatures(rule.required_features as string[], "rule required_features");
    const dataScope = rule.data_scope as RecordValue | null;
    if (dataScope !== null) {
      validateSupportedFeatures(dataScope.required_features as string[], "DataScope required_features");
    }
  }
  const baselineValue = data.authorization_baseline as RecordValue | null;
  if (baselineValue !== null && baselineValue.data_scope !== null) {
    validateSupportedFeatures(
      (baselineValue.data_scope as RecordValue).required_features as string[],
      "authorization baseline DataScope required_features",
    );
  }
  const baseline = baselineValue === null ? null : normalizeDecisionBaseline(baselineValue);

  // Frozen decision bundle validation sequence (policy.ts executePolicyDecision).
  const { rules: orderedRules, descriptors: orderedDescriptors } = normalizeDecisionBundle(
    bundleValue,
    types,
    baselineValue === null || baseline === null ? null : { value: baselineValue, normalized: baseline },
  );
  const requestEnvironment = environment.request as RecordValue;
  const requestAction = requestEnvironment.action as string;
  const target = orderedDescriptors.find((descriptor) => descriptor.action === requestAction);
  if (target === undefined) throw integrityError("request action has no EffectiveActionDescriptor");
  const effectiveCategory = target.effective_category as string;
  const approvalRequired = effectiveCategory === "CRITICAL_APPROVAL";
  for (const rule of orderedRules) {
    const dataScope = rule.data_scope as RecordValue | null;
    if (dataScope !== null && dataScope.policy_revision !== bundleValue.policy_revision) {
      throw new ContractError("revision_conflict", "rule DataScope policy_revision differs from the bundle revision");
    }
  }
  if (!((bundleValue.not_before as string) <= effectiveNow && effectiveNow < (bundleValue.valid_until as string))) {
    throw new ContractError("snapshot_stale", "effective_now is outside the bundle material window");
  }
  const freshnessValidUntil = VALID_UNTIL_FIELDS.map((key) => validUntil[key] as string).reduce(
    (left, right) => (left < right ? left : right),
  );

  const buildResult = (
    decision: LocalPepDecision,
    matchedRuleIds: readonly string[],
    dataScopes: readonly RecordValue[],
    fieldProjection: RecordValue | null,
    reasonCode: string | null,
    freshnessBoundMs: number,
    effectiveDeadline: string | null,
  ): LocalPepDecisionResult => ({
    decision,
    effective_category: effectiveCategory,
    approval_required: approvalRequired,
    data_scopes: structuredClone(dataScopes) as RecordValue[],
    field_projection: fieldProjection === null ? null : structuredClone(fieldProjection),
    matched_rule_ids: [...matchedRuleIds],
    reason_code: reasonCode,
    freshness_bound_ms: freshnessBoundMs,
    valid_until: freshnessValidUntil,
    effective_deadline: effectiveDeadline,
  });

  // Category gate: FRESH_SENSITIVE / CRITICAL_APPROVAL fail closed.
  const freshReason = FRESH_CATEGORIES[effectiveCategory];
  if (freshReason !== undefined) {
    const bound = Math.min(
      freshness.attestation_max_stale_ms as number,
      freshness.bundle_max_stale_ms as number,
      freshness.descriptor_effective_max_stale_ms as number,
      0,
    );
    return buildResult("DENY", [], [], null, freshReason, bound, null);
  }

  let bound: number;
  if (effectiveCategory === "PUBLIC_NONSECURITY") {
    bound = Math.min(
      freshness.attestation_max_stale_ms as number,
      freshness.bundle_max_stale_ms as number,
    );
  } else {
    const categoryCap = CATEGORY_CAP_MS[effectiveCategory];
    if (categoryCap === undefined) throw invalidRequest("effective_category is not recognised");
    bound = Math.min(
      freshness.attestation_max_stale_ms as number,
      freshness.bundle_max_stale_ms as number,
      freshness.descriptor_effective_max_stale_ms as number,
      categoryCap,
    );
  }
  if (deltaMs(effectiveNow, issuedAt) < -FUTURE_SKEW_MS) {
    throw new ContractError("snapshot_stale", "attestation issued_at is in the future");
  }
  const ageMs = Math.max(0, deltaMs(effectiveNow, issuedAt));
  if (effectiveCategory !== "PUBLIC_NONSECURITY" && ageMs >= bound) {
    throw new ContractError("snapshot_stale", "material age reached the effective freshness bound");
  }
  for (const label of VALID_UNTIL_FIELDS) {
    if (effectiveNow >= (validUntil[label] as string)) {
      throw new ContractError("snapshot_stale", `effective_now reached the ${label} valid_until`);
    }
  }
  if (scopeNotAfter !== null && effectiveNow >= (scopeNotAfter as string)) {
    throw new ContractError("snapshot_stale", "effective_now reached the scope not_after");
  }

  const registrationResult = registrationState(registration, workloadId, target.manifest_digest as string);
  const { matched, error: evaluationError } = evaluateRules(
    orderedRules,
    environment,
    types,
    effectiveNow,
    registrationResult.moduleId,
    maxInstructions,
    maxDurationMs,
  );
  if (baselineValue !== null && baseline !== null) {
    for (const rule of matched) {
      if (rule.effect !== "ALLOW") continue;
      if (baselineWidened(baselineValue, baseline, rule, bundleValue, environment)) {
        throw new ContractError("forbidden", "effective authorization widens the authorization baseline");
      }
    }
  }
  if (evaluationError !== null) {
    return buildResult("DENY", [], [], null, "runtime_evaluation_error", bound, null);
  }
  if (!registrationResult.active) {
    return buildResult("DENY", [], [], null, "registration_not_active", bound, null);
  }
  const allowRules = matched.filter((rule) => rule.effect === "ALLOW");
  const dataScopes = decisionDataScopes(allowRules);
  const fieldProjection = intersectAllowProjections(allowRules);
  const matchedRuleIds = sortedRuleIds(matched);
  const effects = new Set(matched.map((rule) => rule.effect as string));
  let decision: LocalPepDecision;
  if (effects.has("DENY")) decision = "DENY";
  else if (effects.has("APPROVAL_REQUIRED")) decision = "APPROVAL_REQUIRED";
  else if (effects.has("ALLOW")) decision = approvalRequired ? "APPROVAL_REQUIRED" : "ALLOW";
  else decision = "DENY";
  let reasonCode: string | null;
  let effectiveDeadline: string | null;
  if (decision === "ALLOW") {
    reasonCode = null;
    const candidates: string[] = [bundleValue.valid_until as string, validUntil.attestation as string];
    if (scopeNotAfter !== null) candidates.push(scopeNotAfter as string);
    for (const rule of allowRules) {
      if (rule.expires_at !== null) candidates.push(rule.expires_at as string);
    }
    effectiveDeadline = candidates.reduce((left, right) => (left < right ? left : right));
  } else if (decision === "APPROVAL_REQUIRED") {
    reasonCode = "approval_required";
    effectiveDeadline = null;
  } else {
    reasonCode = "policy_denied";
    effectiveDeadline = null;
  }
  return buildResult(decision, matchedRuleIds, dataScopes, fieldProjection, reasonCode, bound, effectiveDeadline);
}
