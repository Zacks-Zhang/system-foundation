import { Ajv2020 } from "ajv/dist/2020.js";
import type { ValidateFunction } from "ajv";
import addFormatsModule from "ajv-formats";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils.js";

import {
  generatedCatalog,
  policyOperationRequestSchema,
  policyOperationResultSchema,
} from "./_generated/index.js";
import type { PolicyOperationResult } from "./_generated/index.js";
import { ContractError, invalidRequest } from "./errors.js";
import { canonicalHex, canonicalize } from "./json.js";
import { parseJson, topLevelOperationIdentity } from "./raw.js";

type RecordValue = Record<string, unknown>;
export type PolicyValueType = "STRING" | "NUMBER" | "BOOLEAN" | "TIME" | "STRING_SET";
type ExpressionValueType = PolicyValueType | "UNBOUND";

const CURRENT_STAGE = "S05-06";
const STAGE_OPERATIONS = new Set<string>(
  generatedCatalog.policy_operation_registry.stage_allowlists[CURRENT_STAGE],
);
const TARGET_OPERATIONS = new Set<string>(
  generatedCatalog.policy_operation_inventory.map((entry) => entry.operation),
);
const POLICY_VALUE_TYPES = new Set<PolicyValueType>([
  "STRING",
  "NUMBER",
  "BOOLEAN",
  "TIME",
  "STRING_SET",
]);
const DATA_SCOPE_OPERATORS = new Set([
  "AND",
  "OR",
  "NOT",
  "EQ",
  "NE",
  "IN",
  "NOT_IN",
  "LT",
  "LE",
  "GT",
  "GE",
  "STARTS_WITH",
  "ENDS_WITH",
  "CONTAINS",
]);
const DATA_SCOPE_SOURCES = new Set([
  "TENANT",
  "CALLER",
  "RESOURCE_ATTRIBUTE",
  "RESOURCE_INSTANCE",
  "REQUEST",
]);
const DATA_SCOPE_OPERATIONS = new Set(["list", "count", "aggregate", "sort", "export", "get"]);
const ATTRIBUTE_TYPES: Readonly<Record<string, Readonly<Record<string, PolicyValueType>>>> = {
  ACTOR: {
    actor_kind: "STRING",
    user_id: "STRING",
    membership_id: "STRING",
    org_unit_ids: "STRING_SET",
  },
  DELEGATION: {
    leaf_delegation_id: "STRING",
    root_delegation_id: "STRING",
    remaining_depth: "NUMBER",
    chain_digest: "STRING",
  },
  TENANT: { tenant_id: "STRING" },
  CALLER: { caller_id: "STRING", client_id: "STRING" },
  REQUEST: {
    action: "STRING",
    resource_type: "STRING",
    operation_digest: "STRING",
    request_id: "STRING",
  },
  RESOURCE_INSTANCE: { digest: "STRING" },
};
const SUPPRESSED_EFFECTS = Object.freeze([
  "business_write",
  "grant_consumption",
  "permit_issuance",
  "success_audit",
  "external_send",
] as const);
const DATA_SCOPE_DOMAIN = "omni.foundation.data-scope.v1";
const DATA_SCOPE_PLAN_DOMAIN = "omni.foundation.data-scope-plan.v1";
const POLICY_SOURCE_DOMAIN = "omni.foundation.policy-source.v1";
const POLICY_COMPOSITION_DOMAIN = "omni.foundation.policy-composition.v1";
const POLICY_RBAC_INPUTS_DOMAIN = "omni.foundation.policy-rbac-inputs.v1";
const POLICY_FRAGMENT_DOMAIN = "omni.foundation.policy-fragment.v1";
export const POLICY_BUNDLE_DOMAIN = "omni.foundation.policy-bundle.v1";
const POLICY_PROVENANCE_PROOF_DOMAIN = "omni.foundation.policy-provenance-proof.v1";
const RBAC_INPUT_DOMAIN = "omni.foundation.rbac-input.v1";
const POLICY_BUNDLE_SCHEMA = "omni.foundation.policy-bundle.v1";
const POLICY_PROVENANCE_PROOF_SCHEMA = "omni.foundation.policy-provenance-proof.v1";
const APPROVAL_FEATURE = "approval-grant-v1";
const DEPENDENCY_ORDER = ["GLOBAL", "TENANT", "CALLER"] as const;
const CATEGORY_RANK: Readonly<Record<string, number>> = {
  PUBLIC_NONSECURITY: 0,
  LOCAL_READ: 1,
  LOCAL_WRITE: 2,
  FRESH_SENSITIVE: 3,
  CRITICAL_APPROVAL: 4,
};
const RBAC_RULE_ID_DOMAIN = "omni.foundation.rbac-rule-id.v1";
const SCOPE_RANK: Readonly<Record<string, number>> = { GLOBAL: 0, TENANT: 1, CALLER: 2 };
// Source-to-feature derivation for DataScope required_features. The derived names
// are checked against the generated catalog; this table is not an allowlist.
const RESOURCE_ATTRIBUTE_FEATURE = "resource-attributes-v1";
const RESOURCE_INSTANCE_FEATURE = "resource-instance-digest-v1";
// The generated catalog is the only feature authority.
const SUPPORTED_FEATURES = new Set<string>(generatedCatalog.features);
const REQUEST_BUDGET = generatedCatalog.policy_budget_profiles.S05_OPERATION_BUDGET_V1.limits;
const EXPR_BUDGETS = Object.freeze({
  policy: {
    depth: 16,
    fanout: 64,
    nodes: 256,
    attributes: 64,
    serialized: 65536,
    instructions: 4096,
    deadlineMs: 10,
  },
  dataScope: {
    depth: 8,
    fanout: 32,
    nodes: 128,
    attributes: 32,
    serialized: 32768,
    instructions: 2048,
    deadlineMs: 10,
  },
} as const);
const encoder = new TextEncoder();

const ajv = new Ajv2020({
  allErrors: true,
  ownProperties: true,
  strict: true,
  validateFormats: true,
});
const addFormats = addFormatsModule.default;
addFormats(ajv);
for (const keyword of [
  "x-bounded-map",
  "x-contract-version",
  "x-deduplicate-before-digest",
  "x-revision-max",
  "x-source-id",
  "x-unordered",
]) {
  ajv.addKeyword({ keyword, code: () => undefined });
}

const requestValidator: ValidateFunction = ajv.compile(policyOperationRequestSchema);
const resultValidator: ValidateFunction = ajv.compile(policyOperationResultSchema);
// Exercise each generated discriminator once so first-call JIT work is not
// charged to a caller's 50 ms aggregate operation deadline.
requestValidator({});
resultValidator({});

function isRecord(value: unknown): value is RecordValue {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

// Canonical order with one canonicalization per element (the same decorate-sort
// pattern as the Contract/Python key-based sort), so large STRING_SET literals stay
// inside the local deadline instead of re-serializing both sides per comparison.
export function sortCanonical<T>(values: readonly T[]): T[] {
  return values
    .map((item) => ({ item, key: canonicalHex(item) }))
    .sort((left, right) => (left.key < right.key ? -1 : left.key > right.key ? 1 : 0))
    .map((entry) => entry.item);
}

export function canonicalEqual(left: unknown, right: unknown): boolean {
  return canonicalHex(left) === canonicalHex(right);
}

function domainDigestBytes(domain: string, value: unknown): Uint8Array {
  const body = canonicalize(value);
  const prefix = utf8ToBytes(domain);
  const input = new Uint8Array(prefix.length + 1 + body.length);
  input.set(prefix);
  input[prefix.length] = 0;
  input.set(body, prefix.length + 1);
  return sha256(input);
}

export function domainDigest(domain: string, value: unknown): string {
  return `sha256:${bytesToHex(domainDigestBytes(domain, value))}`;
}

function nodeCount(value: unknown): number {
  if (Array.isArray(value)) return 1 + value.reduce<number>((total, item) => total + nodeCount(item), 0);
  if (isRecord(value)) {
    return 1 + Object.values(value).reduce<number>((total, item) => total + nodeCount(item), 0);
  }
  return 1;
}

// S05_OPERATION_BUDGET_V1 charges one policy expression node for every object
// carrying an "op" member anywhere in the request, so nested conditions and
// DataScope expressions inside RBAC sources are counted like S05-02 values.
function policyExpressionNodes(value: unknown): number {
  if (Array.isArray(value)) return value.reduce<number>((total, item) => total + policyExpressionNodes(item), 0);
  if (!isRecord(value)) return 0;
  return (Object.hasOwn(value, "op") ? 1 : 0)
    + Object.values(value).reduce<number>((total, item) => total + policyExpressionNodes(item), 0);
}

function arrayLength(value: unknown): number {
  return Array.isArray(value) ? value.length : 0;
}

// S05-04 charges one policy expression node for every "op" object inside a
// rule condition, following only the args chain; DataScope and RBAC permission
// expressions are not part of that count.
function conditionExpressionNodes(expression: unknown): number {
  if (!isRecord(expression)) return 0;
  const own = Object.hasOwn(expression, "op") ? 1 : 0;
  return Array.isArray(expression.args)
    ? own + expression.args.reduce<number>((total, item) => total + conditionExpressionNodes(item), 0)
    : own;
}

function ruleConditionNodes(rules: readonly RecordValue[]): number {
  return rules.reduce(
    (total, rule) => total + (rule.conditions === null ? 0 : conditionExpressionNodes(rule.conditions)),
    0,
  );
}

function ruleActionEdges(rules: readonly RecordValue[]): number {
  return rules.reduce((total, rule) => total + arrayLength(rule.actions), 0);
}

// Permissions and bindings are flattened over every RBAC input before the
// global P + B*P relation-edge count is taken.
function rbacInputEdges(inputs: readonly RecordValue[]): number {
  const permissions = inputs.reduce(
    (total, input) => (input.role_definitions as RecordValue[])
      .reduce((count, role) => count + arrayLength(role.permissions), total),
    0,
  );
  const bindings = inputs.reduce((total, input) => total + arrayLength(input.role_bindings), 0);
  return permissions + bindings * permissions;
}

function measureWorkUnits(request: RecordValue, jsonNodes: number, policyExprNodes: number): number {
  const operation = request.operation;
  let ruleCount = 0;
  let effectiveActionCount = 0;
  let relationEdges = 0;
  if (operation === "policy_source_digest") {
    ruleCount = request.direct_rule === null ? 0 : 1;
    relationEdges = [request.role_definition, request.role_binding, request.permission, request.direct_rule]
      .filter((member) => member !== null).length + (request.role_binding === null ? 0 : 1);
  } else if (operation === "policy_composition_digest") {
    relationEdges = arrayLength(request.policy_dependencies);
  } else if (operation === "policy_rbac_inputs_digest") {
    for (const input of request.inputs as RecordValue[]) {
      relationEdges += arrayLength(input.role_definitions) + 2 * arrayLength(input.role_bindings);
    }
  } else if (operation === "policy_rbac_compile") {
    const permissionCounts = new Map<unknown, number>(
      (request.role_definitions as RecordValue[]).map((role) => [role.role_id, arrayLength(role.permissions)]),
    );
    ruleCount = (request.role_bindings as RecordValue[]).reduce(
      (total, binding) => total + (permissionCounts.get(binding.role_id) ?? 0),
      0,
    );
    effectiveActionCount = arrayLength(request.effective_actions);
    relationEdges = arrayLength(request.role_definitions) + 2 * arrayLength(request.role_bindings);
  } else if (operation === "policy_fragment_digest") {
    const value = request.value as RecordValue;
    ruleCount = arrayLength(value.rules);
    effectiveActionCount = arrayLength(value.effective_actions);
    relationEdges = ruleActionEdges(value.rules as RecordValue[]);
  } else if (operation === "policy_decision") {
    const value = request.value as RecordValue;
    ruleCount = arrayLength(value.rules);
    effectiveActionCount = arrayLength(value.effective_actions);
    relationEdges = arrayLength(value.policy_dependencies) + ruleActionEdges(value.rules as RecordValue[]);
  } else if (operation === "policy_head_validate") {
    const bundle = (request.bundle ?? null) as RecordValue | null;
    if (bundle !== null) {
      ruleCount = arrayLength(bundle.rules);
      effectiveActionCount = arrayLength(bundle.effective_actions);
    }
    // bundle.policy_dependencies must equal value.policy_dependencies and is
    // therefore never counted as a second set of relation edges.
    relationEdges = arrayLength((request.value as RecordValue).policy_dependencies);
    for (const member of ["previous", "checkpoint"] as const) {
      const head = (request[member] ?? null) as RecordValue | null;
      if (head !== null) relationEdges += arrayLength(head.policy_dependencies);
    }
  } else if (operation === "authorization_data_scope_validate" || operation === "delegation_constraints_validate") {
    // Neither operation carries rules, effective actions or relation edges.
    relationEdges = 0;
  } else if (operation === "policy_bundle_self_validate") {
    const bundle = request.value as RecordValue;
    ruleCount = arrayLength(bundle.rules);
    effectiveActionCount = arrayLength(bundle.effective_actions);
    relationEdges = arrayLength(bundle.policy_dependencies) + ruleActionEdges(bundle.rules as RecordValue[]);
  } else if (operation === "policy_bundle_compile" || operation === "policy_bundle_provenance_validate") {
    const value = request.value as RecordValue;
    const fragments = value.fragments as RecordValue[];
    const rules = fragments.flatMap((fragment) => fragment.rules as RecordValue[]);
    ruleCount = rules.length;
    effectiveActionCount = fragments.reduce(
      (total, fragment) => total + arrayLength(fragment.effective_actions),
      0,
    );
    // compile carries policy_dependencies at the request level; the
    // provenance context carries them inside its bundle.
    const dependencies = operation === "policy_bundle_provenance_validate"
      ? (value.bundle as RecordValue).policy_dependencies
      : value.policy_dependencies;
    relationEdges = arrayLength(dependencies)
      + ruleActionEdges(rules)
      + arrayLength(Object.keys(value.manifest_actions as RecordValue))
      + rbacInputEdges(value.rbac_inputs as RecordValue[]);
  }
  return jsonNodes + policyExprNodes + 2 * ruleCount + 2 * effectiveActionCount + relationEdges;
}

function policyExpressionNodesFor(request: RecordValue): number {
  const value = request.value as RecordValue;
  if (
    request.operation === "policy_fragment_digest"
    || request.operation === "policy_bundle_self_validate"
    || request.operation === "policy_decision"
  ) {
    return ruleConditionNodes(value.rules as RecordValue[]);
  }
  if (request.operation === "policy_bundle_compile" || request.operation === "policy_bundle_provenance_validate") {
    const fragments = value.fragments as RecordValue[];
    return ruleConditionNodes(fragments.flatMap((fragment) => fragment.rules as RecordValue[]));
  }
  return policyExpressionNodes(request);
}

function enforceAggregateStructure(raw: Uint8Array, request: RecordValue): void {
  const jsonNodes = nodeCount(request);
  const workUnits = measureWorkUnits(request, jsonNodes, policyExpressionNodesFor(request));
  if (
    raw.byteLength > REQUEST_BUDGET.request_bytes
    || jsonNodes > REQUEST_BUDGET.json_nodes
    || workUnits > REQUEST_BUDGET.work_units
  ) {
    throw invalidRequest("Policy request exceeds the aggregate operation budget");
  }
}

function enforceAggregateDeadline(startedAt: number): void {
  if (performance.now() - startedAt > REQUEST_BUDGET.deadline_ms) {
    throw invalidRequest("Policy request exceeds the aggregate operation deadline");
  }
}

function reject(operation: string, errorCode: string): PolicyOperationResult {
  const result: RecordValue = {
    accepted: false,
    canonical_hex: null,
    decision: null,
    digest: null,
    error_code: errorCode,
    matched_rule_ids: [],
    operation,
    proof_kind: null,
    provenance_proof: null,
    suppressed_effects: [...SUPPRESSED_EFFECTS],
    value: null,
  };
  // Every public result, including the "unknown" sentinel, must satisfy the
  // generated result schema directly.
  if (!resultValidator(result)) {
    throw invalidRequest("generated rejected PolicyOperationResult schema rejected the result");
  }
  return result as PolicyOperationResult;
}

function accept(
  operation: string,
  canonical: Uint8Array,
  digest: string | null = null,
  proofKind: "SELF_ONLY" | "PROVENANCE" | null = null,
  provenanceProof: RecordValue | null = null,
): PolicyOperationResult {
  const result: RecordValue = {
    accepted: true,
    canonical_hex: bytesToHex(canonical),
    decision: null,
    digest,
    error_code: null,
    matched_rule_ids: [],
    operation,
    proof_kind: proofKind,
    provenance_proof: provenanceProof,
    suppressed_effects: [],
    value: null,
  };
  if (!resultValidator(result)) {
    const first = resultValidator.errors?.[0];
    throw invalidRequest(
      `generated accepted PolicyOperationResult schema rejected the result at ${first?.instancePath || "<root>"}`,
    );
  }
  return result as PolicyOperationResult;
}

export function validatePolicyScope(value: unknown): RecordValue {
  if (!isRecord(value)) throw invalidRequest("PolicyScope must be an object");
  const kind = value.scope_type;
  const tenant = value.tenant_id;
  const caller = value.caller_id;
  if (kind === "GLOBAL") {
    if (tenant !== null || caller !== null || value.scope_key !== "global") {
      throw invalidRequest("GLOBAL PolicyScope fields and scope_key are inconsistent");
    }
  } else if (kind === "TENANT") {
    if (typeof tenant !== "string" || caller !== null || value.scope_key !== `tenant:${tenant}`) {
      throw invalidRequest("TENANT PolicyScope fields and scope_key are inconsistent");
    }
  } else if (kind === "CALLER") {
    if (
      typeof tenant !== "string"
      || typeof caller !== "string"
      || value.scope_key !== `caller:${tenant}:${caller}`
    ) {
      throw invalidRequest("CALLER PolicyScope fields and scope_key are inconsistent");
    }
  } else {
    throw invalidRequest("PolicyScope type is not supported");
  }
  return structuredClone(value);
}

function attributeType(
  source: unknown,
  name: unknown,
  resourceAttributes: Readonly<Record<string, PolicyValueType>>,
  scopeMode: boolean,
  allowUnboundResourceAttribute: boolean,
): ExpressionValueType {
  if (typeof source !== "string" || typeof name !== "string") {
    throw invalidRequest("attribute source and name must be strings");
  }
  if (source === "RESOURCE_ATTRIBUTE") {
    const declared = resourceAttributes[name];
    // "map is None" (allowUnboundResourceAttribute) yields the UNBOUND sentinel
    // for conditions and DataScope expressions alike (S05-04 fragment/self paths).
    if (declared === undefined && allowUnboundResourceAttribute) return "UNBOUND";
    if (declared === undefined || !POLICY_VALUE_TYPES.has(declared)) {
      throw invalidRequest(`RESOURCE_ATTRIBUTE is not declared: ${name}`);
    }
    return declared;
  }
  const declared = ATTRIBUTE_TYPES[source]?.[name];
  if (declared === undefined) {
    throw invalidRequest(`attribute source/name is not whitelisted: ${source}.${name}`);
  }
  if (scopeMode) {
    if (!DATA_SCOPE_SOURCES.has(source)) throw invalidRequest(`DataScope source is not whitelisted: ${source}`);
    if (source === "REQUEST" && name !== "operation_digest") {
      throw invalidRequest("DataScope may reference only REQUEST.operation_digest");
    }
    if (source === "RESOURCE_INSTANCE" && name !== "digest") {
      throw invalidRequest("DataScope may reference only RESOURCE_INSTANCE.digest");
    }
  }
  return declared;
}

function literalType(value: RecordValue): PolicyValueType {
  const kind = value.type as PolicyValueType;
  if (!POLICY_VALUE_TYPES.has(kind)) throw invalidRequest("literal type is not whitelisted");
  if (kind === "STRING" && (typeof value.value !== "string" || encoder.encode(value.value).length > 2048)) {
    throw invalidRequest("STRING literal exceeds 2048 UTF-8 bytes");
  }
  if (kind === "NUMBER" && (typeof value.value !== "number" || !Number.isFinite(value.value))) {
    throw invalidRequest("NUMBER literal must be finite");
  }
  if (kind === "BOOLEAN" && typeof value.value !== "boolean") {
    throw invalidRequest("BOOLEAN literal must be a boolean");
  }
  if (kind === "STRING_SET") {
    const items = value.value;
    if (!Array.isArray(items) || items.length === 0 || new Set(items).size !== items.length) {
      throw invalidRequest("STRING_SET must be a non-empty unique string array");
    }
    for (const item of items) {
      if (typeof item !== "string" || encoder.encode(item).length > 2048) {
        throw invalidRequest("STRING_SET items exceed 2048 UTF-8 bytes");
      }
    }
  }
  return kind;
}

function expressionType(
  expression: RecordValue,
  resourceAttributes: Readonly<Record<string, PolicyValueType>>,
  scopeMode: boolean,
  allowUnboundResourceAttribute: boolean,
): ExpressionValueType {
  const op = expression.op;
  const args = expression.args;
  if (typeof op !== "string" || !Array.isArray(args)) throw invalidRequest("PolicyExpr shape is invalid");
  const operandTypes = args.map((operand) => {
    if (!isRecord(operand)) throw invalidRequest("expression operand must be an object");
    if (typeof operand.op === "string") {
      return expressionType(operand, resourceAttributes, scopeMode, allowUnboundResourceAttribute);
    }
    if (operand.kind === "ATTR") {
      return attributeType(
        operand.source,
        operand.name,
        resourceAttributes,
        scopeMode,
        allowUnboundResourceAttribute,
      );
    }
    if (operand.kind === "LITERAL") return literalType(operand);
    throw invalidRequest("expression operand is not one of the closed forms");
  });
  // Slot-by-slot signature inference: a signature is compatible when every slot
  // equals the expected type or is UNBOUND. Exactly one compatible signature is
  // required; zero or several candidates are rejected no matter how many UNBOUND
  // slots the expression has.
  const matches = (patterns: ReadonlySet<readonly PolicyValueType[]>): boolean => {
    if (!allowUnboundResourceAttribute && operandTypes.includes("UNBOUND")) return false;
    const candidates = [...patterns].filter((pattern) =>
      operandTypes.length === pattern.length
      && operandTypes.every((actual, index) => actual === "UNBOUND" || actual === pattern[index])
    );
    return candidates.length === 1;
  };
  if (op === "AND" || op === "OR") {
    if (operandTypes.some((type) => type !== "BOOLEAN" && type !== "UNBOUND")) {
      throw invalidRequest(`${op} operands must be BOOLEAN`);
    }
    return "BOOLEAN";
  }
  if (op === "NOT") {
    if (operandTypes.length !== 1 || (operandTypes[0] !== "BOOLEAN" && operandTypes[0] !== "UNBOUND")) {
      throw invalidRequest("NOT requires one BOOLEAN");
    }
    return "BOOLEAN";
  }
  if (op === "EXISTS") {
    if (args.length !== 1 || !isRecord(args[0]) || args[0].kind !== "ATTR") {
      throw invalidRequest("EXISTS requires one ATTR");
    }
    return "BOOLEAN";
  }
  if (op === "EQ" || op === "NE") {
    if (operandTypes.length !== 2 || !matches(new Set([...POLICY_VALUE_TYPES].map((type) => [type, type])))) {
      throw invalidRequest(`${op} requires equal types`);
    }
    return "BOOLEAN";
  }
  if (op === "IN" || op === "NOT_IN") {
    const patterns: PolicyValueType[][] = [["STRING", "STRING_SET"]];
    if (scopeMode) patterns.push(["STRING_SET", "STRING_SET"]);
    if (!matches(new Set(patterns))) {
      throw invalidRequest(`${op} requires a string or string set membership comparison`);
    }
    return "BOOLEAN";
  }
  if (["LT", "LE", "GT", "GE", "TIME_BEFORE", "TIME_AFTER"].includes(op)) {
    const allowed = op.startsWith("TIME_") ? new Set(["TIME"]) : new Set(["NUMBER", "TIME"]);
    const patterns = [...allowed].map((type) => [type, type] as PolicyValueType[]);
    if (!matches(new Set(patterns))) {
      throw invalidRequest(`${op} operands have incompatible types`);
    }
    return "BOOLEAN";
  }
  if (op === "STARTS_WITH" || op === "ENDS_WITH" || op === "CONTAINS") {
    const patterns: readonly PolicyValueType[][] = op === "CONTAINS"
      ? [["STRING", "STRING"], ["STRING_SET", "STRING"]]
      : [["STRING", "STRING"]];
    if (!matches(new Set(patterns))) throw invalidRequest(`${op} operand types are incompatible`);
    return "BOOLEAN";
  }
  throw invalidRequest(`Policy operator is not whitelisted: ${op}`);
}

// One memo per validation pass. An operand's normalized copy and its canonical key are
// pure functions of its raw subtree, so both are built the first time they are needed and
// reused by every AND/OR ancestor that ranks the operand and by the final normalized tree.
// Without the reuse a nested unordered member is cloned and sorted once per ancestor level
// and every ancestor re-serializes its whole subtree, which pushes a statically legal
// expression past the local and aggregate deadlines.
interface NormalizedOperand {
  value: RecordValue;
  // Set only for an expression operand: its already normalized operands.
  operands: NormalizedOperand[] | null;
  key: string | null;
}

type NormalizedOperandMemo = WeakMap<RecordValue, NormalizedOperand>;

// The canonical bytes of a normalized expression node are its normalized operands'
// canonical bytes inside a fixed wrapper, so a key is assembled from the operand keys
// instead of re-serializing the subtree. Canonical hex preserves byte order, so
// concatenating hex fragments is the same ranking as concatenating the bytes.
const CANONICAL_ARGS_OPEN = bytesToHex(utf8ToBytes('{"args":['));
const CANONICAL_OPERAND_SEPARATOR = bytesToHex(utf8ToBytes(","));

function normalizedOperandKey(operand: NormalizedOperand): string {
  if (operand.key !== null) return operand.key;
  const key = operand.operands === null
    ? canonicalHex(operand.value)
    : CANONICAL_ARGS_OPEN
      + operand.operands.map((child) => normalizedOperandKey(child)).join(CANONICAL_OPERAND_SEPARATOR)
      + bytesToHex(utf8ToBytes(`],"op":${JSON.stringify(operand.value.op as string)}}`));
  operand.key = key;
  return key;
}

function normalizeOperand(
  argument: unknown,
  resourceAttributes: Readonly<Record<string, PolicyValueType>>,
  scopeMode: boolean,
  allowUnboundResourceAttribute: boolean,
  memo: NormalizedOperandMemo,
): NormalizedOperand {
  if (!isRecord(argument)) throw invalidRequest("expression operand must be an object");
  const cached = memo.get(argument);
  if (cached !== undefined) return cached;
  let normalized: NormalizedOperand;
  if (typeof argument.op === "string") {
    normalized = normalizeExpression(
      argument,
      resourceAttributes,
      scopeMode,
      allowUnboundResourceAttribute,
      memo,
    );
  } else if (argument.kind === "ATTR") {
    attributeType(
      argument.source,
      argument.name,
      resourceAttributes,
      scopeMode,
      allowUnboundResourceAttribute,
    );
    normalized = { value: structuredClone(argument), operands: null, key: null };
  } else if (argument.kind === "LITERAL") {
    literalType(argument);
    const literal = structuredClone(argument);
    if (literal.type === "STRING_SET" && Array.isArray(literal.value)) {
      literal.value = sortCanonical(literal.value as string[]);
    }
    normalized = { value: literal, operands: null, key: null };
  } else {
    throw invalidRequest("expression operand is not one of the closed forms");
  }
  memo.set(argument, normalized);
  return normalized;
}

function normalizeExpression(
  value: unknown,
  resourceAttributes: Readonly<Record<string, PolicyValueType>>,
  scopeMode: boolean,
  allowUnboundResourceAttribute: boolean,
  memo: NormalizedOperandMemo,
): NormalizedOperand {
  if (!isRecord(value)) throw invalidRequest("PolicyExpr must be an object");
  const op = value.op;
  const args = value.args;
  if (typeof op !== "string" || !Array.isArray(args)) throw invalidRequest("PolicyExpr shape is invalid");
  if (scopeMode && !DATA_SCOPE_OPERATORS.has(op)) throw invalidRequest(`DataScope operator is not whitelisted: ${op}`);
  const operands = args.map((argument) => normalizeOperand(
    argument,
    resourceAttributes,
    scopeMode,
    allowUnboundResourceAttribute,
    memo,
  ));
  return {
    value: { op, args: operands.map((operand) => operand.value) },
    operands,
    key: null,
  };
}

function walkExpression(
  expression: RecordValue,
  resourceAttributes: Readonly<Record<string, PolicyValueType>>,
  scopeMode: boolean,
  enforceCanonicalArguments: boolean,
  allowUnboundResourceAttribute: boolean,
  memo: NormalizedOperandMemo,
): number {
  const budget = scopeMode ? EXPR_BUDGETS.dataScope : EXPR_BUDGETS.policy;
  let nodes = 0;
  let attributes = 0;
  let instructions = 0;
  let maximumDepth = 0;

  const visit = (value: RecordValue, depth: number): ExpressionValueType => {
    nodes += 1;
    // An operator node costs 2 + its operand count; each operand adds its own cost.
    instructions += 2 + (Array.isArray(value.args) ? value.args.length : 0);
    maximumDepth = Math.max(maximumDepth, depth);
    if (depth > budget.depth) throw invalidRequest("PolicyExpr exceeds the nesting-depth budget");
    const op = value.op;
    const args = value.args;
    if (typeof op !== "string" || !Array.isArray(args)) throw invalidRequest("PolicyExpr shape is invalid");
    const maximum = op === "AND" || op === "OR" ? budget.fanout : 2;
    const minimum = op === "NOT" || op === "EXISTS" ? 1 : 2;
    if (args.length < minimum || args.length > maximum) throw invalidRequest(`${op} has an invalid argument count`);
    if ((op === "AND" || op === "OR") && enforceCanonicalArguments) {
      // The rank of an operand is its complete canonical bytes after its own unordered
      // members are normalized, so a nested STRING_SET can never change a rank. The
      // declared order itself is never sorted, deduplicated or rewritten. Each operand is
      // normalized once and its key is assembled from its operands' keys, so an ancestor
      // never re-normalizes or re-serializes a descendant.
      const keys = args.map((item) => normalizedOperandKey(
        normalizeOperand(
          item,
          resourceAttributes,
          scopeMode,
          allowUnboundResourceAttribute,
          memo,
        ),
      ));
      // The keys are already canonical hex, and hex order is byte order, so the declared
      // order is compared against a plain sort instead of re-canonicalizing every key once
      // per comparison.
      const sortedKeys = [...keys].sort();
      if (keys.some((key, index) => key !== sortedKeys[index]) || new Set(keys).size !== keys.length) {
        throw invalidRequest(`${op} arguments must be caller-sorted and unique`);
      }
    }
    for (const child of args) {
      if (!isRecord(child)) throw invalidRequest("expression operand must be an object");
      if (typeof child.op === "string") {
        visit(child, depth + 1);
      } else if (child.kind === "ATTR") {
        nodes += 1;
        attributes += 1;
        instructions += 1;
        attributeType(
          child.source,
          child.name,
          resourceAttributes,
          scopeMode,
          allowUnboundResourceAttribute,
        );
      } else if (child.kind === "LITERAL") {
        nodes += 1;
        literalType(child);
        // A STRING_SET literal costs 1 + its element count; every other literal costs 1.
        instructions += child.type === "STRING_SET"
          ? 1 + (child.value as string[]).length
          : 1;
      } else {
        throw invalidRequest("expression operand is not one of the closed forms");
      }
    }
    return expressionType(value, resourceAttributes, scopeMode, allowUnboundResourceAttribute);
  };

  if (visit(expression, 1) !== "BOOLEAN") throw invalidRequest("top-level PolicyExpr must be BOOLEAN");
  if (nodes > budget.nodes || attributes > budget.attributes || canonicalize(expression).length > budget.serialized) {
    throw invalidRequest("PolicyExpr exceeds its local budget");
  }
  return instructions;
}

function validateExpression(
  value: unknown,
  resourceAttributes: Readonly<Record<string, PolicyValueType>>,
  scopeMode: boolean,
  allowUnboundResourceAttribute = false,
): RecordValue {
  if (!isRecord(value)) throw invalidRequest("PolicyExpr must be an object");
  const startedAt = performance.now();
  const memo: NormalizedOperandMemo = new WeakMap();
  const strictInstructions = walkExpression(
    value,
    resourceAttributes,
    scopeMode,
    true,
    allowUnboundResourceAttribute,
    memo,
  );
  const normalized = normalizeExpression(
    value,
    resourceAttributes,
    scopeMode,
    allowUnboundResourceAttribute,
    memo,
  ).value;
  const normalizedInstructions = walkExpression(
    normalized,
    resourceAttributes,
    scopeMode,
    false,
    allowUnboundResourceAttribute,
    memo,
  );
  const budget = scopeMode ? EXPR_BUDGETS.dataScope : EXPR_BUDGETS.policy;
  if (
    strictInstructions > budget.instructions
    || normalizedInstructions > budget.instructions
    || performance.now() - startedAt > budget.deadlineMs
  ) {
    throw invalidRequest("PolicyExpr exceeds its local instruction or deadline budget");
  }
  return normalized;
}

function featureSet(expression: RecordValue): Set<string> {
  const features = new Set<string>();
  const visit = (value: unknown): void => {
    if (!isRecord(value)) throw invalidRequest("DataScope expression operand must be an object");
    if (value.kind === "ATTR") {
      if (value.source === "RESOURCE_ATTRIBUTE") features.add(RESOURCE_ATTRIBUTE_FEATURE);
      if (value.source === "RESOURCE_INSTANCE") features.add(RESOURCE_INSTANCE_FEATURE);
      return;
    }
    if (value.kind === "LITERAL") return;
    if (typeof value.op !== "string" || !Array.isArray(value.args)) throw invalidRequest("DataScope expression is invalid");
    value.args.forEach(visit);
  };
  visit(expression);
  return features;
}

function ruleSourceFeatures(
  conditions: RecordValue | null,
  dataScope: RecordValue | null,
): Set<string> {
  const features = new Set<string>();
  if (conditions !== null) {
    for (const feature of featureSet(conditions)) features.add(feature);
  }
  if (dataScope !== null) {
    for (const feature of featureSet(dataScope.expression as RecordValue)) features.add(feature);
  }
  return features;
}

export function validateSupportedFeatures(value: readonly string[], label: string): void {
  if (value.some((feature) => !SUPPORTED_FEATURES.has(feature))) {
    throw invalidRequest(`${label} contains an unsupported feature`);
  }
}

function resourceAttributeNames(expression: unknown, names = new Set<string>()): Set<string> {
  if (!isRecord(expression)) return names;
  if (expression.kind === "ATTR") {
    if (expression.source === "RESOURCE_ATTRIBUTE" && typeof expression.name === "string") names.add(expression.name);
    return names;
  }
  if (Array.isArray(expression.args)) expression.args.forEach((item) => resourceAttributeNames(item, names));
  return names;
}

function normalizeDataScope(
  value: unknown,
  resourceAttributes: Readonly<Record<string, PolicyValueType>>,
  allowUnboundResourceAttribute = false,
  verifyDigest = true,
): RecordValue {
  if (!isRecord(value)) throw invalidRequest("DataScope must be an object");
  const scope = structuredClone(value);
  // Feature names are validated against the generated catalog before any
  // type-map, source or digest relation work.
  if (!Array.isArray(scope.required_features) || scope.required_features.some((item) => typeof item !== "string")) {
    throw invalidRequest("DataScope required_features must be a string array");
  }
  const requiredFeatures = scope.required_features as string[];
  if (new Set(requiredFeatures).size !== requiredFeatures.length) {
    throw invalidRequest("DataScope required_features must be unique");
  }
  validateSupportedFeatures(requiredFeatures, "required_features");
  scope.expression = validateExpression(scope.expression, resourceAttributes, true, allowUnboundResourceAttribute);
  scope.required_features = sortCanonical(requiredFeatures);
  const actual = featureSet(scope.expression as RecordValue);
  const declared = new Set(scope.required_features as string[]);
  if (actual.size !== declared.size || [...actual].some((item) => !declared.has(item))) {
    throw new ContractError(
      "integrity_error",
      "DataScope required_features do not match the actual expression semantics",
    );
  }
  // The S05-04 fragment/self paths carry no request type map: feature closure
  // still applies, but the scope_digest is only verified with a type map.
  if (!verifyDigest) return scope;
  const body = structuredClone(scope);
  delete body.scope_digest;
  const expected = domainDigest(DATA_SCOPE_DOMAIN, body);
  if (scope.scope_digest !== expected) {
    throw new ContractError("integrity_error", "DataScope scope_digest does not match its body");
  }
  return scope;
}

export function validateTypeMap(value: unknown): Record<string, PolicyValueType> {
  if (!isRecord(value)) throw invalidRequest("resource_attribute_type_map must be an object");
  const result: Record<string, PolicyValueType> = {};
  for (const [name, declared] of Object.entries(value)) {
    if (typeof declared !== "string" || !POLICY_VALUE_TYPES.has(declared as PolicyValueType)) {
      throw invalidRequest("resource_attribute_type_map contains an unsupported type");
    }
    result[name] = declared as PolicyValueType;
  }
  return result;
}

function validateDataScopeWithMap(request: RecordValue): { scope: RecordValue; types: Record<string, PolicyValueType> } {
  const types = validateTypeMap(request.resource_attribute_type_map);
  const scope = normalizeDataScope(request.value, types);
  const actual = resourceAttributeNames((scope.expression as RecordValue));
  const declared = new Set(Object.keys(types));
  if ([...actual].some((name) => !declared.has(name))) {
    throw invalidRequest("resource_attribute_type_map is missing a referenced attribute");
  }
  if ([...declared].some((name) => !actual.has(name))) {
    throw new ContractError("integrity_error", "resource_attribute_type_map contains an unused attribute");
  }
  return { scope, types };
}

function compileDataScope(request: RecordValue): { canonical: Uint8Array; digest: string } {
  if (!Array.isArray(request.available_features)) throw invalidRequest("available_features must be an array");
  const availableFeatures = request.available_features as string[];
  if (availableFeatures.some((feature) => typeof feature !== "string")) {
    throw invalidRequest("available_features must be a string array");
  }
  // Catalog membership of available_features is checked before any type-map or
  // digest relation work.
  validateSupportedFeatures(availableFeatures, "available_features");
  const resourceAttributes = validateTypeMap(request.resource_attribute_types);
  const scope = normalizeDataScope(request.value, resourceAttributes);
  if (scope.resource_type !== request.expected_resource_type) {
    throw invalidRequest("DataScope resource_type differs from the expected action resource type");
  }
  if (scope.policy_revision !== request.expected_policy_revision) {
    throw invalidRequest("DataScope policy_revision differs from the expected policy revision");
  }
  const mapping = request.field_mapping;
  if (!isRecord(mapping) || !isRecord(mapping.fields)) throw invalidRequest("field_mapping must contain digest and fields");
  if (scope.attribute_schema_digest !== mapping.digest) {
    throw new ContractError("integrity_error", "DataScope attribute_schema_digest differs from field_mapping.digest");
  }
  const available = new Set(availableFeatures);
  if ((scope.required_features as string[]).some((feature) => !available.has(feature))) {
    throw invalidRequest("DataScope requires an unavailable feature");
  }
  const fields = validateTypeMap(mapping.fields);
  if (!canonicalEqual(sortCanonical(Object.keys(fields)), sortCanonical(Object.keys(resourceAttributes)))) {
    throw new ContractError("integrity_error", "field_mapping.fields must exactly match resource_attribute_types");
  }
  for (const [name, type] of Object.entries(resourceAttributes)) {
    if (fields[name] !== type) {
      throw new ContractError("integrity_error", `field_mapping type differs for ${name}`);
    }
  }
  if (!Array.isArray(request.operations) || request.operations.some((item) => typeof item !== "string" || !DATA_SCOPE_OPERATIONS.has(item))) {
    throw invalidRequest("DataScope operations are empty or unsupported");
  }
  if (typeof scope.scope_digest !== "string" || typeof scope.resource_type !== "string" || typeof scope.policy_revision !== "string") {
    throw invalidRequest("DataScope identity fields are invalid");
  }
  const plan = {
    schema: "omni.foundation.data-scope-plan.v1",
    scope_digest: scope.scope_digest,
    resource_type: scope.resource_type,
    policy_revision: scope.policy_revision,
    predicate: scope.expression,
    operations: sortCanonical([...new Set(request.operations as string[])]),
  };
  return { canonical: canonicalize(plan), digest: domainDigest(DATA_SCOPE_PLAN_DOMAIN, plan) };
}

function sameScope(left: RecordValue, right: RecordValue): boolean {
  return left.scope_type === right.scope_type
    && left.tenant_id === right.tenant_id
    && left.caller_id === right.caller_id
    && left.scope_key === right.scope_key;
}

function scopeRank(scope: RecordValue): number {
  const rank = SCOPE_RANK[scope.scope_type as string];
  if (rank === undefined) throw invalidRequest("PolicyScope type is not supported");
  return rank;
}

function compareScopePrecedence(left: RecordValue, right: RecordValue): number {
  const rank = scopeRank(left) - scopeRank(right);
  if (rank !== 0) return rank;
  const leftKey = left.scope_key as string;
  const rightKey = right.scope_key as string;
  return leftKey < rightKey ? -1 : leftKey > rightKey ? 1 : 0;
}

// Canonical UTC millisecond strings compare lexically; equality with
// expires_at means expired.
export function withinTimeWindow(notBefore: unknown, expiresAt: unknown, effectiveNow: string): boolean {
  return (notBefore === null || (notBefore as string) <= effectiveNow)
    && (expiresAt === null || effectiveNow < (expiresAt as string));
}

export function integrity(message: string): ContractError {
  return new ContractError("integrity_error", message);
}

// Duplicate and conflicting identities are both invalid_request; only the
// message distinguishes them.
function rejectIdentityConflicts(
  items: readonly RecordValue[],
  identity: (item: RecordValue) => unknown,
  label: string,
): void {
  const bodies = new Map<string, string>();
  for (const item of items) {
    const key = canonicalHex(identity(item));
    const body = canonicalHex(item);
    const previous = bodies.get(key);
    if (previous !== undefined) {
      throw invalidRequest(previous === body
        ? `${label} contains a duplicate element`
        : `${label} contains conflicting identities`);
    }
    bodies.set(key, body);
  }
}

function normalizeFieldProjection(value: unknown): RecordValue | null {
  if (value === null) return null;
  return { fields: sortCanonical((value as RecordValue).fields as string[]) };
}

function normalizePermission(permission: RecordValue, types: Readonly<Record<string, PolicyValueType>>): RecordValue {
  return {
    permission_id: permission.permission_id,
    actions: sortCanonical(permission.actions as string[]),
    resource_types: sortCanonical(permission.resource_types as string[]),
    conditions: permission.conditions === null ? null : validateExpression(permission.conditions, types, false),
    data_scope: permission.data_scope === null ? null : normalizeDataScope(permission.data_scope, types),
    field_projection: normalizeFieldProjection(permission.field_projection),
  };
}

function normalizeRoleDefinition(role: RecordValue, types: Readonly<Record<string, PolicyValueType>>): RecordValue {
  const { permissions, ...rest } = role;
  return {
    ...structuredClone(rest),
    // The generated schema does not mark RoleDefinition.permissions as
    // x-unordered, so declaration order is significant for every digest.
    permissions: (permissions as RecordValue[]).map((permission) => normalizePermission(permission, types)),
  };
}

function normalizeDirectRule(rule: RecordValue, types: Readonly<Record<string, PolicyValueType>>): RecordValue {
  const { actions, resource_types, conditions, data_scope, field_projection, module_ids, required_features, ...rest } = rule;
  const normalized: RecordValue = {
    ...structuredClone(rest),
    actions: sortCanonical(actions as string[]),
    resource_types: sortCanonical(resource_types as string[]),
    conditions: conditions === null ? null : validateExpression(conditions, types, false),
    data_scope: data_scope === null ? null : normalizeDataScope(data_scope, types),
    field_projection: normalizeFieldProjection(field_projection),
    // An omitted optional module_ids is normalized to the explicit empty
    // array so DIRECT sources share the compiled rule's member shape.
    module_ids: module_ids === undefined ? [] : sortCanonical(module_ids as string[]),
    required_features: sortCanonical(required_features as string[]),
  };
  return normalized;
}

function rejectRbacIdentityConflicts(roleDefinitions: readonly RecordValue[], roleBindings: readonly RecordValue[]): void {
  rejectIdentityConflicts(roleDefinitions, (role) => role.role_id, "role_definitions");
  rejectIdentityConflicts(roleBindings, (binding) => binding.role_binding_id, "role_bindings");
  for (const role of roleDefinitions) {
    rejectIdentityConflicts(role.permissions as RecordValue[], (permission) => permission.permission_id, "role permissions");
  }
}

function enforceRbacScopes(
  roleDefinitions: readonly RecordValue[],
  roleBindings: readonly RecordValue[],
  scope: RecordValue,
): void {
  for (const role of roleDefinitions) {
    if (!sameScope(role.scope as RecordValue, scope)) {
      throw integrity("RoleDefinition scope differs from the request scope");
    }
  }
  for (const binding of roleBindings) {
    if (!sameScope(binding.scope as RecordValue, scope)) {
      throw integrity("RoleBinding scope differs from the request scope");
    }
  }
}

function normalizeRbacObjects(
  roleDefinitions: readonly RecordValue[],
  roleBindings: readonly RecordValue[],
  types: Readonly<Record<string, PolicyValueType>>,
): { definitions: RecordValue[]; bindings: RecordValue[] } {
  return {
    definitions: roleDefinitions.map((role) => normalizeRoleDefinition(role, types)),
    bindings: roleBindings.map((binding) => structuredClone(binding)),
  };
}

// Object relation is checked for every participating binding before any
// revision relation, so a missing role outranks a stale revision.
function enforceBindingRelations(
  bindings: readonly RecordValue[],
  definitions: readonly RecordValue[],
  participates: (binding: RecordValue) => boolean,
): void {
  const roles = new Map<unknown, RecordValue>(definitions.map((role) => [role.role_id, role]));
  const participating = bindings.filter(participates);
  for (const binding of participating) {
    if (!roles.has(binding.role_id)) {
      throw integrity("RoleBinding references a missing RoleDefinition");
    }
  }
  for (const binding of participating) {
    if (binding.role_definition_revision !== roles.get(binding.role_id)?.role_revision) {
      throw invalidRequest("RoleBinding revision differs from its RoleDefinition revision");
    }
  }
}

function roleBindingSourcePreimage(
  permission: RecordValue,
  binding: RecordValue,
  role: RecordValue,
  scope: RecordValue,
): RecordValue {
  return { permission, role_binding: binding, role_definition: role, scope };
}

function executePolicySourceDigest(request: RecordValue): PolicyOperationResult {
  const operation = "policy_source_digest";
  const scope = validatePolicyScope(request.scope);
  const types = validateTypeMap(request.resource_attribute_type_map);
  const roleBindingSource = request.source_kind === "ROLE_BINDING";
  const unionValid = roleBindingSource
    ? request.role_definition !== null && request.role_binding !== null && request.permission !== null && request.direct_rule === null
    : request.direct_rule !== null && request.role_definition === null && request.role_binding === null && request.permission === null;
  if (!unionValid) throw invalidRequest("policy_source_digest union fields do not match source_kind");
  if (roleBindingSource) {
    rejectIdentityConflicts(
      (request.role_definition as RecordValue).permissions as RecordValue[],
      (permission) => permission.permission_id,
      "role permissions",
    );
  }
  const sourceScopes = roleBindingSource
    ? [(request.role_definition as RecordValue).scope, (request.role_binding as RecordValue).scope]
    : [(request.direct_rule as RecordValue).source_scope];
  for (const sourceScope of sourceScopes) {
    if (!sameScope(sourceScope as RecordValue, scope)) {
      throw integrity("policy source scope differs from the request scope");
    }
  }
  let preimage: RecordValue;
  if (roleBindingSource) {
    const permission = normalizePermission(request.permission as RecordValue, types);
    const role = normalizeRoleDefinition(request.role_definition as RecordValue, types);
    const binding = structuredClone(request.role_binding) as RecordValue;
    if (binding.role_id !== role.role_id) {
      throw integrity("RoleBinding does not reference the request RoleDefinition");
    }
    const member = (role.permissions as RecordValue[])
      .find((item) => item.permission_id === permission.permission_id);
    if (member === undefined || !canonicalEqual(member, permission)) {
      throw integrity("permission is not a member of the RoleDefinition");
    }
    if (binding.role_definition_revision !== role.role_revision) {
      throw invalidRequest("RoleBinding revision differs from its RoleDefinition revision");
    }
    preimage = roleBindingSourcePreimage(permission, binding, role, scope);
  } else {
    const rule = normalizeDirectRule(request.direct_rule as RecordValue, types);
    if (
      rule.rule_origin !== "DIRECT"
      || rule.source_role_binding_id !== null
      || rule.source_role_binding_revision !== null
      || rule.source_role_definition_revision !== null
      || rule.source_permission_id !== null
    ) {
      throw integrity("DIRECT policy source must not carry RoleBinding references");
    }
    if (rule.source_revision !== rule.rule_revision) {
      throw integrity("DIRECT policy source_revision must equal rule_revision");
    }
    // A DIRECT rule cannot carry its own source digest: the input value is
    // neither digested nor compared, and the preimage pins it to null.
    preimage = { direct_rule: { ...rule, source_digest: null }, scope };
  }
  return accept(operation, canonicalize(preimage), domainDigest(POLICY_SOURCE_DOMAIN, preimage));
}

function dependencyApplies(target: RecordValue, dependency: RecordValue): boolean {
  if (dependency.scope_type === "GLOBAL") return true;
  if (dependency.scope_type === "TENANT") {
    return scopeRank(target) >= 1 && target.tenant_id === dependency.tenant_id;
  }
  return target.scope_type === "CALLER"
    && target.tenant_id === dependency.tenant_id
    && target.caller_id === dependency.caller_id;
}

function executePolicyCompositionDigest(request: RecordValue): PolicyOperationResult {
  const operation = "policy_composition_digest";
  const scope = validatePolicyScope(request.scope);
  const dependencies = request.policy_dependencies as RecordValue[];
  const dependencyScopes = dependencies.map((dependency) => validatePolicyScope(dependency.scope));
  let previous: RecordValue | undefined;
  for (const current of dependencyScopes) {
    if (previous !== undefined && compareScopePrecedence(previous, current) >= 0) {
      throw invalidRequest("policy_dependencies must be strictly ordered by scope precedence");
    }
    previous = current;
  }
  for (const dependencyScope of dependencyScopes) {
    if (!dependencyApplies(scope, dependencyScope)) {
      throw integrity("policy dependency scope does not apply to the target scope");
    }
  }
  const preimage = {
    policy_dependencies: structuredClone(dependencies),
    rbac_compiler_owner: request.rbac_compiler_owner,
    rbac_compiler_revision: request.rbac_compiler_revision,
    rbac_compiler_version: request.rbac_compiler_version,
    scope,
  };
  return accept(operation, canonicalize(preimage), domainDigest(POLICY_COMPOSITION_DOMAIN, preimage));
}

function executePolicyRbacInputsDigest(request: RecordValue): PolicyOperationResult {
  const operation = "policy_rbac_inputs_digest";
  const types = validateTypeMap(request.resource_attribute_type_map);
  const seenScopes: RecordValue[] = [];
  const inputs = (request.inputs as RecordValue[]).map((input) => {
    const scope = validatePolicyScope(input.scope);
    if (seenScopes.some((previous) => sameScope(previous, scope))) {
      throw invalidRequest("policy_rbac_inputs_digest inputs must carry distinct scopes");
    }
    seenScopes.push(scope);
    return normalizeRbacInput(input, types);
  });
  inputs.sort((left, right) => compareScopePrecedence(left.scope as RecordValue, right.scope as RecordValue));
  return accept(operation, canonicalize(inputs), domainDigest(POLICY_RBAC_INPUTS_DOMAIN, inputs));
}

// One PolicyRBACInput normalized for the S05-03 inputs digest and the S05-04
// per-dependency rbac_input_digest: identity conflicts (invalid_request) and
// scope relations (integrity_error) are settled before ACTIVE binding
// relations, so the outcome never depends on array order.
function normalizeRbacInput(input: RecordValue, types: Readonly<Record<string, PolicyValueType>>): RecordValue {
  const scope = validatePolicyScope(input.scope);
  const roleDefinitions = input.role_definitions as RecordValue[];
  const roleBindings = input.role_bindings as RecordValue[];
  rejectRbacIdentityConflicts(roleDefinitions, roleBindings);
  enforceRbacScopes(roleDefinitions, roleBindings, scope);
  const { definitions, bindings } = normalizeRbacObjects(roleDefinitions, roleBindings, types);
  enforceBindingRelations(bindings, definitions, (binding) => binding.state === "ACTIVE");
  return {
    role_bindings: sortCanonical(bindings),
    role_definitions: sortCanonical(definitions),
    scope,
  };
}

export function normalizeEffectiveAction(action: RecordValue): RecordValue {
  const normalized = structuredClone(action);
  const projection = normalized.approval_request_field_projection;
  if (isRecord(projection)) projection.fields = sortCanonical(projection.fields as string[]);
  return normalized;
}

function effectiveActionDigest(action: RecordValue): string {
  const body = structuredClone(action);
  delete body.action_descriptor_digest;
  return domainDigest(generatedCatalog.effective_action_digest_domain, body);
}

function compileRule(scope: RecordValue, role: RecordValue, binding: RecordValue, permission: RecordValue): RecordValue {
  const requiredFeatures = new Set<string>(["policy-rbac-v1"]);
  if (permission.conditions !== null || permission.data_scope !== null) requiredFeatures.add("policy-ast-v1");
  if (permission.data_scope !== null) {
    for (const feature of (permission.data_scope as RecordValue).required_features as string[]) {
      requiredFeatures.add(feature);
    }
  }
  for (const feature of ruleSourceFeatures(
    permission.conditions as RecordValue | null,
    permission.data_scope as RecordValue | null,
  )) requiredFeatures.add(feature);
  const bindingRevision = binding.role_binding_revision;
  return {
    actions: permission.actions,
    approval_template_id: null,
    approval_template_revision: null,
    conditions: permission.conditions,
    data_scope: permission.data_scope,
    effect: "ALLOW",
    expires_at: null,
    field_projection: permission.field_projection,
    module_ids: [],
    not_before: null,
    principal_selector: structuredClone(binding.principal_selector),
    required_features: sortCanonical([...requiredFeatures]),
    resource_types: permission.resource_types,
    rule_id: `rb-${bytesToHex(domainDigestBytes(RBAC_RULE_ID_DOMAIN, {
      scope_key: scope.scope_key,
      role_binding_id: binding.role_binding_id,
      role_binding_revision: bindingRevision,
      role_id: role.role_id,
      role_definition_revision: binding.role_definition_revision,
      permission_id: permission.permission_id,
    }))}`,
    rule_origin: "ROLE_BINDING",
    rule_revision: bindingRevision,
    source_digest: domainDigest(
      POLICY_SOURCE_DOMAIN,
      roleBindingSourcePreimage(permission, binding, role, scope),
    ),
    source_permission_id: permission.permission_id,
    source_revision: bindingRevision,
    source_role_binding_id: binding.role_binding_id,
    source_role_binding_revision: bindingRevision,
    source_role_definition_revision: role.role_revision,
    source_scope: structuredClone(binding.scope),
  };
}

function executePolicyRbacCompile(request: RecordValue): PolicyOperationResult {
  const operation = "policy_rbac_compile";
  const scope = validatePolicyScope(request.scope);
  const types = validateTypeMap(request.resource_attribute_type_map);
  const effectiveNow = request.effective_now as string;
  const roleDefinitions = request.role_definitions as RecordValue[];
  const roleBindings = request.role_bindings as RecordValue[];
  rejectRbacIdentityConflicts(roleDefinitions, roleBindings);
  enforceRbacScopes(roleDefinitions, roleBindings, scope);
  const actions = request.effective_actions as RecordValue[];
  // Duplicate identities are rejected before any digest work, like the
  // generated x-deduplicate-before-digest rule.
  rejectIdentityConflicts(actions, (action) => action.action, "effective_actions");
  const normalizedActions = actions.map((action) => ({ action, normalized: normalizeEffectiveAction(action) }));
  for (const { action, normalized } of normalizedActions) {
    if (effectiveActionDigest(normalized) !== action.action_descriptor_digest) {
      throw integrity("EffectiveActionDescriptor action_descriptor_digest does not match its body");
    }
  }
  const { definitions, bindings } = normalizeRbacObjects(roleDefinitions, roleBindings, types);
  const effectiveActions = sortCanonical(normalizedActions.map((entry) => entry.normalized));
  const participates = (binding: RecordValue): boolean =>
    binding.state === "ACTIVE" && withinTimeWindow(binding.not_before, binding.expires_at, effectiveNow);
  enforceBindingRelations(bindings, definitions, participates);
  const roles = new Map<unknown, RecordValue>(definitions.map((role) => [role.role_id, role]));
  const rules: RecordValue[] = [];
  for (const binding of bindings) {
    if (!participates(binding)) continue;
    const role = roles.get(binding.role_id) as RecordValue;
    if (role.state !== "ACTIVE" || !withinTimeWindow(role.not_before, role.expires_at, effectiveNow)) continue;
    for (const permission of role.permissions as RecordValue[]) {
      rules.push(compileRule(scope, role, binding, permission));
    }
  }
  const fragment = {
    effective_actions: effectiveActions,
    policy_revision: request.policy_revision,
    rules: sortCanonical(rules),
    scope,
  };
  return accept(operation, canonicalize(fragment), domainDigest(POLICY_FRAGMENT_DOMAIN, fragment));
}

// ---- S05-04: fragment, bundle and typed validation proof ----

export type TypeMap = Readonly<Record<string, PolicyValueType>>;

function ruleIdentity(rule: RecordValue): unknown {
  return [(rule.source_scope as RecordValue).scope_key, rule.rule_id];
}

// Without a request type map (fragment digest / self validation) a
// RESOURCE_ATTRIBUTE reference stays UNBOUND and the DataScope scope_digest is
// not verified; catalog membership and feature closure still apply.
function normalizeRuleDataScope(value: unknown, types: TypeMap | null): RecordValue {
  return types === null ? normalizeDataScope(value, {}, true, false) : normalizeDataScope(value, types);
}

function normalizePolicyRule(rule: RecordValue, types: TypeMap | null): RecordValue {
  const { actions, resource_types, conditions, data_scope, field_projection, module_ids, required_features, ...rest } = rule;
  return {
    ...structuredClone(rest),
    actions: sortCanonical(actions as string[]),
    resource_types: sortCanonical(resource_types as string[]),
    conditions: conditions === null ? null : validateExpression(conditions, types ?? {}, false, types === null),
    data_scope: data_scope === null ? null : normalizeRuleDataScope(data_scope, types),
    field_projection: normalizeFieldProjection(field_projection),
    module_ids: module_ids === undefined ? [] : sortCanonical(module_ids as string[]),
    required_features: sortCanonical(required_features as string[]),
  };
}

// derived(rule) = the S05-03 compiler markers of a ROLE_BINDING rule ∪ data_scope
// features ∪ attribute/instance source features ∪ approval-grant-v1 for
// APPROVAL_REQUIRED. The marker part matches compileRule: every ROLE_BINDING
// rule carries policy-rbac-v1 and adds policy-ast-v1 with an AST (conditions
// or data_scope); a DIRECT rule derives neither marker.
// Compilation and closure share ruleSourceFeatures so conditions and DataScope
// expression sources produce the same required_features.
function ruleDerivedFeatures(rule: RecordValue): Set<string> {
  const derived = new Set<string>();
  const dataScope = rule.data_scope as RecordValue | null;
  if (rule.rule_origin === "ROLE_BINDING") {
    derived.add("policy-rbac-v1");
    if (rule.conditions !== null || dataScope !== null) derived.add("policy-ast-v1");
  }
  if (dataScope !== null) {
    for (const feature of dataScope.required_features as string[]) derived.add(feature);
  }
  for (const feature of ruleSourceFeatures(
    rule.conditions as RecordValue | null,
    dataScope,
  )) derived.add(feature);
  if (rule.effect === "APPROVAL_REQUIRED") derived.add(APPROVAL_FEATURE);
  return derived;
}

function enforceRuleFeatures(rule: RecordValue): void {
  const declared = rule.required_features as string[];
  validateSupportedFeatures(declared, "rule required_features");
  const derived = ruleDerivedFeatures(rule);
  if (derived.size !== declared.length || declared.some((feature) => !derived.has(feature))) {
    throw integrity("rule required_features do not match rule semantics");
  }
}

export function normalizeDescriptorVerified(descriptor: RecordValue): RecordValue {
  const normalized = normalizeEffectiveAction(descriptor);
  if (effectiveActionDigest(normalized) !== descriptor.action_descriptor_digest) {
    throw integrity("EffectiveActionDescriptor action_descriptor_digest does not match its body");
  }
  return normalized;
}

// Fragment-level identity collisions are invalid_request for byte-identical and
// conflicting bodies alike, and are settled before rule feature closure.
function normalizePolicyFragment(value: RecordValue, types: TypeMap | null): RecordValue {
  const scope = validatePolicyScope(value.scope);
  const rules = (value.rules as RecordValue[]).map((rule) => {
    const normalized = normalizePolicyRule(rule, types);
    validatePolicyScope(normalized.source_scope);
    return normalized;
  });
  rejectIdentityConflicts(rules, ruleIdentity, "fragment rules");
  for (const rule of rules) enforceRuleFeatures(rule);
  // Duplicate or conflicting action identities are rejected before any
  // descriptor digest is recomputed (S05-03 duplicate-action-before-digest).
  rejectIdentityConflicts(value.effective_actions as RecordValue[], (descriptor) => descriptor.action, "effective actions");
  const descriptors = (value.effective_actions as RecordValue[]).map(normalizeDescriptorVerified);
  return {
    scope,
    policy_revision: value.policy_revision,
    rules: sortCanonical(rules),
    effective_actions: sortCanonical(descriptors),
  };
}

// A bundle must carry exactly one dependency per scope layer up to its own
// (GLOBAL 1, TENANT 2, CALLER 3), strictly ordered and all applicable.
export function dependencyLayer(dependencies: readonly RecordValue[], target: RecordValue): RecordValue[] {
  if (dependencies.length !== scopeRank(target) + 1) {
    throw integrity("policy_dependencies do not match the complete target scope layer");
  }
  const normalized = dependencies.map((dependency) => ({
    ...structuredClone(dependency),
    scope: validatePolicyScope(dependency.scope),
  }));
  for (const dependency of normalized) {
    if (!dependencyApplies(target, dependency.scope as RecordValue)) {
      throw integrity("policy dependency scope is not applicable to the target scope");
    }
  }
  if (normalized.some((dependency, index) => (dependency.scope as RecordValue).scope_type !== DEPENDENCY_ORDER[index])) {
    throw integrity("policy_dependencies are not in GLOBAL/TENANT/CALLER order");
  }
  if (new Set(normalized.map((dependency) => (dependency.scope as RecordValue).scope_key)).size !== normalized.length) {
    throw integrity("policy_dependencies contain duplicate scopes");
  }
  return normalized;
}

export function compositionDigestOf(
  dependencies: readonly RecordValue[],
  owner: unknown,
  revision: unknown,
  version: unknown,
  scope: RecordValue,
): string {
  return domainDigest(POLICY_COMPOSITION_DOMAIN, {
    policy_dependencies: structuredClone(dependencies) as unknown,
    rbac_compiler_owner: owner,
    rbac_compiler_revision: revision,
    rbac_compiler_version: version,
    scope,
  });
}

// Bundle-level rule identities: a byte-identical duplicate is a structural
// invalid_request, while one identity carrying two bodies is integrity_error
// (fragment-level duplicates were already rejected inside each fragment).
export function rejectByteIdenticalRules(rules: readonly RecordValue[]): void {
  const bodies = new Set<string>();
  for (const rule of rules) {
    const body = canonicalHex(rule);
    if (bodies.has(body)) throw invalidRequest("PolicyBundle rules contain duplicate source-scope identities");
    bodies.add(body);
  }
}

// A byte-identical element inside a logical unordered set is a structural
// invalid_request; a conflicting body for one action identity stays rank 8.
export function rejectByteIdenticalDescriptors(descriptors: readonly RecordValue[]): void {
  const bodies = new Set<string>();
  for (const descriptor of descriptors) {
    const body = canonicalHex(descriptor);
    if (bodies.has(body)) throw invalidRequest("PolicyBundle effective_actions contain duplicate elements");
    bodies.add(body);
  }
}

export function rejectBundleRuleIdentities(rules: readonly RecordValue[]): void {
  const bodies = new Map<string, string>();
  for (const rule of rules) {
    const identity = canonicalHex(ruleIdentity(rule));
    const body = canonicalHex(rule);
    const previous = bodies.get(identity);
    if (previous !== undefined) {
      if (previous === body) throw invalidRequest("PolicyBundle rules contain duplicate source-scope identities");
      throw integrity("PolicyBundle rules contain conflicting source-scope identities");
    }
    bodies.set(identity, body);
  }
}

// Bundle-level action identities are settled in first-seen order: a repeated
// body is invalid_request, while a second body for an existing identity is
// integrity_error. Projection normalization happens without digest work.
function rejectBundleDescriptorIdentities(descriptors: readonly RecordValue[]): void {
  const bodies = new Map<string, string>();
  for (const descriptor of descriptors.map(normalizeEffectiveAction)) {
    const identity = descriptor.action as string;
    const body = canonicalHex(descriptor);
    const previous = bodies.get(identity);
    if (previous !== undefined) {
      if (previous === body) throw invalidRequest("PolicyBundle effective_actions contain duplicate elements");
      throw integrity("PolicyBundle effective_actions contain conflicting elements for one identity");
    }
    bodies.set(identity, body);
  }
}

export function enforceDependencyScopes(rules: readonly RecordValue[], dependencies: readonly RecordValue[]): void {
  const keys = new Set(dependencies.map((dependency) => (dependency.scope as RecordValue).scope_key));
  if (rules.some((rule) => !keys.has((rule.source_scope as RecordValue).scope_key as string))) {
    throw integrity("rule source scope is not a bundle dependency");
  }
}

function normalizeTriples(
  dependencies: readonly RecordValue[],
  fragments: readonly RecordValue[],
  inputs: readonly RecordValue[],
  types: TypeMap,
): { fragments: RecordValue[]; inputs: RecordValue[]; inputsDigest: string } {
  if (fragments.length !== dependencies.length || dependencies.length !== inputs.length) {
    throw integrity("fragments, policy_dependencies and rbac_inputs must correspond one-to-one");
  }
  const normalizedFragments: RecordValue[] = [];
  const normalizedInputs: RecordValue[] = [];
  for (let index = 0; index < dependencies.length; index += 1) {
    const dependency = dependencies[index] as RecordValue;
    const fragment = normalizePolicyFragment(fragments[index] as RecordValue, types);
    if (!sameScope(fragment.scope as RecordValue, dependency.scope as RecordValue) || fragment.policy_revision !== dependency.revision) {
      throw integrity("fragment scope or revision differs from its dependency");
    }
    if (domainDigest(POLICY_FRAGMENT_DOMAIN, fragment) !== dependency.digest) {
      throw integrity("fragment digest differs from its dependency");
    }
    const rbac = normalizeRbacInput(inputs[index] as RecordValue, types);
    if (!sameScope(rbac.scope as RecordValue, dependency.scope as RecordValue)) {
      throw integrity("rbac_input scope differs from its dependency");
    }
    const body = { role_bindings: rbac.role_bindings, role_definitions: rbac.role_definitions };
    if (domainDigest(RBAC_INPUT_DOMAIN, body) !== dependency.rbac_input_digest) {
      throw integrity("dependency rbac_input_digest does not match its source inputs");
    }
    normalizedFragments.push(fragment);
    normalizedInputs.push(rbac);
  }
  const orderedInputs = [...normalizedInputs]
    .sort((left, right) => compareScopePrecedence(left.scope as RecordValue, right.scope as RecordValue));
  return {
    fragments: normalizedFragments,
    inputs: normalizedInputs,
    inputsDigest: domainDigest(POLICY_RBAC_INPUTS_DOMAIN, orderedInputs),
  };
}

// Same-action descriptors merge: binding fields must agree, the highest risk
// category and the smallest staleness win, and the body digest is recomputed.
// On equal categories the first descriptor in dependency order stays the base.
function mergeDescriptors(descriptors: readonly RecordValue[]): RecordValue[] {
  const merged = new Map<string, RecordValue>();
  for (const descriptor of descriptors) {
    const action = descriptor.action as string;
    const existing = merged.get(action);
    if (existing === undefined) {
      merged.set(action, structuredClone(descriptor));
      continue;
    }
    if (
      descriptor.manifest_digest !== existing.manifest_digest
      || descriptor.approval_template_id !== existing.approval_template_id
      || descriptor.approval_template_revision !== existing.approval_template_revision
    ) {
      throw integrity("one action maps to conflicting Manifest or approval bindings");
    }
    const descriptorRank = CATEGORY_RANK[descriptor.effective_category as string] as number;
    const existingRank = CATEGORY_RANK[existing.effective_category as string] as number;
    const selected = structuredClone(descriptorRank > existingRank ? descriptor : existing);
    selected.effective_category = descriptorRank > existingRank ? descriptor.effective_category : existing.effective_category;
    selected.effective_max_stale_ms = Math.min(existing.effective_max_stale_ms as number, descriptor.effective_max_stale_ms as number);
    selected.action_descriptor_digest = effectiveActionDigest(selected);
    merged.set(action, selected);
  }
  const result = sortCanonical([...merged.values()]);
  for (const descriptor of result) {
    if (descriptor.effective_category === "CRITICAL_APPROVAL") {
      const required = [
        "approval_template_id",
        "approval_template_revision",
        "oa_capability",
        "approval_request_action",
        "approval_request_field_projection",
      ];
      if (required.some((field) => descriptor[field] === null)) {
        throw integrity("CRITICAL_APPROVAL promotion lacks an approval binding");
      }
    }
  }
  return result;
}

// Wire order: members are deduplicated and sorted by the (manifest_digest,
// action) tuple before the manifest-set domain digest.
export function manifestSetDigest(
  rules: readonly RecordValue[],
  descriptors: readonly RecordValue[],
  external?: RecordValue,
): string {
  const mapped = new Map<string, unknown>();
  for (const descriptor of descriptors) mapped.set(descriptor.action as string, descriptor.manifest_digest);
  for (const rule of rules) {
    for (const action of rule.actions as string[]) {
      if (!mapped.has(action)) throw integrity("rule action has no EffectiveActionDescriptor");
    }
  }
  if (external !== undefined) {
    const externalKeys = Object.keys(external);
    if (externalKeys.length !== mapped.size || externalKeys.some((action) => mapped.get(action) !== external[action])) {
      throw integrity("external manifest_actions must exactly equal the bundle action mapping");
    }
  }
  const entries = [...mapped].map(([action, manifest_digest]) => ({ manifest_digest, action }));
  entries.sort((left, right) => {
    if (left.manifest_digest !== right.manifest_digest) {
      return (left.manifest_digest as string) < (right.manifest_digest as string) ? -1 : 1;
    }
    return left.action < right.action ? -1 : left.action > right.action ? 1 : 0;
  });
  return domainDigest(generatedCatalog.manifest_set_digest_domain, entries);
}

export function bundleRequiredFeatures(rules: readonly RecordValue[], descriptors: readonly RecordValue[]): string[] {
  const features = new Set<string>();
  for (const rule of rules) {
    for (const feature of rule.required_features as string[]) features.add(feature);
  }
  if (descriptors.some((descriptor) => descriptor.effective_category === "CRITICAL_APPROVAL")) {
    features.add(APPROVAL_FEATURE);
  }
  return sortCanonical([...features]);
}

// Shared self validation: catalog closure, dependency layer, composition,
// rules, descriptors, manifest set, feature closure, windows and content digest.
function normalizePolicyBundle(
  bundle: RecordValue,
  rejectDescriptorIdentityConflicts: boolean,
): RecordValue {
  const inputRules = bundle.rules as RecordValue[];
  validateSupportedFeatures(bundle.required_features as string[], "required_features");
  for (const rule of inputRules) validateSupportedFeatures(rule.required_features as string[], "rule required_features");
  const scope = validatePolicyScope(bundle.scope);
  const dependencies = dependencyLayer(bundle.policy_dependencies as RecordValue[], scope);
  if (
    bundle.composition_digest !== compositionDigestOf(
      dependencies,
      bundle.rbac_compiler_owner,
      bundle.rbac_compiler_revision,
      bundle.rbac_compiler_version,
      scope,
    )
  ) {
    throw integrity("composition_digest does not match its preimage");
  }
  const rules = inputRules.map((rule) => {
    const normalized = normalizePolicyRule(rule, null);
    validatePolicyScope(normalized.source_scope);
    return normalized;
  });
  rejectBundleRuleIdentities(rules);
  enforceDependencyScopes(rules, dependencies);
  for (const rule of rules) enforceRuleFeatures(rule);
  if (!((bundle.not_before as string) < (bundle.valid_until as string))) {
    throw integrity("PolicyBundle time window is empty");
  }
  for (const rule of rules) {
    if (rule.not_before !== null && (rule.not_before as string) < (bundle.not_before as string)) {
      throw integrity("rule not_before is earlier than the bundle window");
    }
    if (rule.expires_at !== null && (rule.expires_at as string) > (bundle.valid_until as string)) {
      throw integrity("rule expires_at is later than the bundle window");
    }
  }
  const orderedRules = sortCanonical(rules);
  // Self-validation settles action identities in first-seen order before
  // descriptor digest recomputation: a repeated body is invalid_request, while
  // a conflicting body for one action identity remains integrity_error. Other
  // operations keep their existing ordering.
  const inputDescriptors = bundle.effective_actions as RecordValue[];
  if (rejectDescriptorIdentityConflicts) {
    rejectBundleDescriptorIdentities(inputDescriptors);
  }
  if (new Set(inputDescriptors.map((descriptor) => descriptor.action)).size !== inputDescriptors.length) {
    throw integrity("PolicyBundle effective_actions contain duplicate actions");
  }
  const descriptors = inputDescriptors.map(normalizeDescriptorVerified);
  const orderedDescriptors = sortCanonical(descriptors);
  if (bundle.manifest_set_digest !== manifestSetDigest(orderedRules, orderedDescriptors)) {
    throw integrity("manifest_set_digest does not match the referenced action set");
  }
  const requiredFeatures = bundleRequiredFeatures(orderedRules, orderedDescriptors);
  if (!canonicalEqual(sortCanonical(bundle.required_features as string[]), requiredFeatures)) {
    throw integrity("bundle required_features do not match rule and action semantics");
  }
  const normalized: RecordValue = {
    ...structuredClone(bundle),
    scope,
    policy_dependencies: dependencies,
    rules: orderedRules,
    effective_actions: orderedDescriptors,
    required_features: requiredFeatures,
  };
  const body = structuredClone(normalized);
  delete body.content_digest;
  delete body.content_signatures;
  if (bundle.content_digest !== domainDigest(POLICY_BUNDLE_DOMAIN, body)) {
    throw integrity("content_digest does not match the bundle body");
  }
  return normalized;
}

// resource_attribute_types must equal the resource types used by rules and
// descriptors, and the type map keys must equal the RESOURCE_ATTRIBUTE names
// used by fragment rules and RBAC permissions: missing → invalid_request,
// unused → integrity_error.
function enforceTypeMaps(
  fragments: readonly RecordValue[],
  inputs: readonly RecordValue[],
  resourceTypes: readonly string[],
  typeMap: RecordValue,
): void {
  const actualTypes = new Set<string>();
  const actualNames = new Set<string>();
  const collect = (rule: RecordValue): void => {
    for (const type of rule.resource_types as string[]) actualTypes.add(type);
    if (rule.conditions !== null) {
      for (const name of resourceAttributeNames(rule.conditions)) actualNames.add(name);
    }
    if (rule.data_scope !== null) {
      for (const name of resourceAttributeNames((rule.data_scope as RecordValue).expression)) actualNames.add(name);
    }
  };
  for (const fragment of fragments) {
    for (const rule of fragment.rules as RecordValue[]) collect(rule);
    for (const descriptor of fragment.effective_actions as RecordValue[]) {
      actualTypes.add(descriptor.resource_type as string);
    }
  }
  for (const input of inputs) {
    for (const role of input.role_definitions as RecordValue[]) {
      for (const permission of role.permissions as RecordValue[]) collect(permission);
    }
  }
  const declaredTypes = new Set(resourceTypes);
  const declaredNames = new Set(Object.keys(typeMap));
  if (
    [...actualTypes].some((type) => !declaredTypes.has(type))
    || [...actualNames].some((name) => !declaredNames.has(name))
  ) {
    throw invalidRequest("resource types or attribute type map do not declare everything the fragments use");
  }
  if (declaredTypes.size !== actualTypes.size || declaredNames.size !== actualNames.size) {
    throw integrity("resource types or attribute type map declare entries that are not used");
  }
}

// Provenance of each bundle rule: DIRECT rules carry no RoleBinding references
// and must re-derive their source digest; ROLE_BINDING rules must resolve to the
// binding, role revision and permission of their dependency's RBAC input.
function enforceRuleSources(rules: readonly RecordValue[], inputs: readonly RecordValue[]): void {
  const inputsByScope = new Map<unknown, RecordValue>(
    inputs.map((input) => [(input.scope as RecordValue).scope_key, input]),
  );
  for (const rule of rules) {
    const scope = rule.source_scope as RecordValue;
    if (rule.rule_origin === "DIRECT") {
      if (
        rule.source_role_binding_id !== null
        || rule.source_role_binding_revision !== null
        || rule.source_role_definition_revision !== null
        || rule.source_permission_id !== null
        || rule.source_revision !== rule.rule_revision
      ) {
        throw invalidRequest("DIRECT rule source fields are not self-consistent");
      }
      const preimage = { direct_rule: { ...rule, source_digest: null }, scope };
      if (rule.source_digest !== domainDigest(POLICY_SOURCE_DOMAIN, preimage)) {
        throw integrity("DIRECT rule source_digest does not match its preimage");
      }
      continue;
    }
    const input = inputsByScope.get(scope.scope_key);
    const binding = (input?.role_bindings as RecordValue[] | undefined)
      ?.find((item) => item.role_binding_id === rule.source_role_binding_id);
    const role = (input?.role_definitions as RecordValue[] | undefined)
      ?.find((item) => item.role_id === binding?.role_id && item.role_revision === rule.source_role_definition_revision);
    const permission = (role?.permissions as RecordValue[] | undefined)
      ?.find((item) => item.permission_id === rule.source_permission_id);
    if (binding === undefined || role === undefined || permission === undefined) {
      throw integrity("ROLE_BINDING rule does not resolve to its source binding, role and permission");
    }
    if (
      binding.role_binding_revision !== rule.rule_revision
      || rule.source_revision !== rule.rule_revision
      || rule.source_role_binding_revision !== rule.rule_revision
    ) {
      throw integrity("ROLE_BINDING rule revision differs from its binding revision");
    }
    const identity = {
      scope_key: scope.scope_key,
      role_binding_id: binding.role_binding_id,
      role_binding_revision: binding.role_binding_revision,
      role_id: binding.role_id,
      role_definition_revision: rule.source_role_definition_revision,
      permission_id: permission.permission_id,
    };
    if (rule.rule_id !== `rb-${bytesToHex(domainDigestBytes(RBAC_RULE_ID_DOMAIN, identity))}`) {
      throw integrity("ROLE_BINDING rule_id does not match its identity preimage");
    }
    if (
      rule.source_digest !== domainDigest(
        POLICY_SOURCE_DOMAIN,
        roleBindingSourcePreimage(permission, binding, role, scope),
      )
    ) {
      throw integrity("ROLE_BINDING rule source_digest does not match its source preimage");
    }
  }
}

function inputWindow(windows: readonly RecordValue[], label: string): [string, string, number] {
  if (windows.length === 0 || windows.some((window) => !((window.not_before as string) < (window.valid_until as string)))) {
    throw invalidRequest(`${label} input_windows must be non-empty with non-empty windows`);
  }
  const first = windows[0] as RecordValue;
  return [
    windows.reduce((latest, window) => ((window.not_before as string) > latest ? (window.not_before as string) : latest), first.not_before as string),
    windows.reduce((earliest, window) => ((window.valid_until as string) < earliest ? (window.valid_until as string) : earliest), first.valid_until as string),
    windows.reduce((minimum, window) => Math.min(minimum, window.max_stale_ms as number), first.max_stale_ms as number),
  ];
}

function executePolicyFragmentDigest(request: RecordValue): PolicyOperationResult {
  const fragment = normalizePolicyFragment(request.value as RecordValue, null);
  return accept(
    "policy_fragment_digest",
    canonicalize(fragment),
    domainDigest(POLICY_FRAGMENT_DOMAIN, fragment),
  );
}

function executePolicyBundleSelfValidate(request: RecordValue): PolicyOperationResult {
  const bundle = normalizePolicyBundle(request.value as RecordValue, true);
  return accept(
    "policy_bundle_self_validate",
    canonicalize(bundle),
    bundle.content_digest as string,
    "SELF_ONLY",
  );
}

function executePolicyBundleCompile(request: RecordValue): PolicyOperationResult {
  const value = request.value as RecordValue;
  const inputFragments = value.fragments as RecordValue[];
  // Feature names are catalog-checked before any scope, dependency or digest work.
  for (const fragment of inputFragments) {
    for (const rule of fragment.rules as RecordValue[]) {
      validateSupportedFeatures(rule.required_features as string[], "rule required_features");
    }
  }
  const scope = validatePolicyScope(value.scope);
  const dependencies = dependencyLayer(value.policy_dependencies as RecordValue[], scope);
  const types = validateTypeMap(value.resource_attribute_type_map);
  const { fragments, inputs, inputsDigest } = normalizeTriples(
    dependencies,
    inputFragments,
    value.rbac_inputs as RecordValue[],
    types,
  );
  const descriptors = mergeDescriptors(
    fragments.flatMap((fragment) => fragment.effective_actions as RecordValue[]),
  );
  const rules = sortCanonical(fragments.flatMap((fragment) => fragment.rules as RecordValue[]));
  rejectBundleRuleIdentities(rules);
  enforceDependencyScopes(rules, dependencies);
  enforceTypeMaps(fragments, inputs, value.resource_attribute_types as string[], value.resource_attribute_type_map as RecordValue);
  const [notBefore, validUntil, maxStaleMs] = inputWindow(value.input_windows as RecordValue[], "compile");
  if (
    value.not_before !== notBefore
    || value.valid_until !== validUntil
    || (value.max_stale_ms as number) > maxStaleMs
    || !(notBefore < validUntil)
  ) {
    throw invalidRequest("PolicyBundle time/staleness window is not the input intersection");
  }
  const requiredFeatures = bundleRequiredFeatures(rules, descriptors);
  validateSupportedFeatures(requiredFeatures, "required_features");
  const bundle: RecordValue = {
    schema: POLICY_BUNDLE_SCHEMA,
    contract_version: "1.0",
    bundle_id: value.bundle_id,
    scope,
    policy_revision: value.policy_revision,
    created_at: value.created_at,
    not_before: value.not_before,
    valid_until: value.valid_until,
    max_stale_ms: value.max_stale_ms,
    default_effect: "DENY",
    rbac_compiler_owner: value.rbac_compiler_owner,
    rbac_compiler_version: value.rbac_compiler_version,
    rbac_compiler_revision: value.rbac_compiler_revision,
    rbac_input_digest: inputsDigest,
    policy_dependencies: dependencies,
    composition_digest: compositionDigestOf(
      dependencies,
      value.rbac_compiler_owner,
      value.rbac_compiler_revision,
      value.rbac_compiler_version,
      scope,
    ),
    rules,
    effective_actions: descriptors,
    required_features: requiredFeatures,
    manifest_set_digest: manifestSetDigest(rules, descriptors, value.manifest_actions as RecordValue),
    content_signatures: structuredClone(value.content_signatures),
  };
  // The content digest preimage excludes both content_digest and content_signatures.
  const contentBody = structuredClone(bundle);
  delete contentBody.content_signatures;
  bundle.content_digest = domainDigest(POLICY_BUNDLE_DOMAIN, contentBody);
  // The compiled bundle must pass the complete self validation; its integrity
  // checks outrank the material time window checked afterwards.
  const normalized = normalizePolicyBundle(bundle, false);
  const effectiveNow = value.effective_now as string;
  if (!((normalized.not_before as string) <= effectiveNow && effectiveNow < (normalized.valid_until as string))) {
    throw new ContractError("snapshot_stale", "effective_now is outside the bundle material window");
  }
  return accept("policy_bundle_compile", canonicalize(normalized), normalized.content_digest as string);
}

function executePolicyBundleProvenanceValidate(request: RecordValue): PolicyOperationResult {
  const value = request.value as RecordValue;
  const available = value.available_features as string[];
  validateSupportedFeatures(available, "available_features");
  const inputBundle = value.bundle as RecordValue;
  const inputFragments = value.fragments as RecordValue[];
  for (const rule of [
    ...(inputBundle.rules as RecordValue[]),
    ...inputFragments.flatMap((fragment) => fragment.rules as RecordValue[]),
  ]) {
    validateSupportedFeatures(rule.required_features as string[], "rule required_features");
  }
  const bundle = normalizePolicyBundle(inputBundle, false);
  const availableSet = new Set(available);
  if ((bundle.required_features as string[]).some((feature) => !availableSet.has(feature))) {
    throw invalidRequest("available_features do not cover the bundle required features");
  }
  const types = validateTypeMap(value.resource_attribute_type_map);
  const dependencies = bundle.policy_dependencies as RecordValue[];
  const { fragments, inputs } = normalizeTriples(
    dependencies,
    inputFragments,
    value.rbac_inputs as RecordValue[],
    types,
  );
  const fragmentRules = sortCanonical(fragments.flatMap((fragment) => fragment.rules as RecordValue[]));
  if (!canonicalEqual(fragmentRules, bundle.rules)) {
    throw integrity("bundle rules differ from the fragment rule union");
  }
  const merged = mergeDescriptors(
    fragments.flatMap((fragment) => fragment.effective_actions as RecordValue[]),
  );
  if (!canonicalEqual(merged, bundle.effective_actions)) {
    throw integrity("bundle effective_actions differ from the merged fragment descriptors");
  }
  enforceTypeMaps(fragments, inputs, value.resource_attribute_types as string[], value.resource_attribute_type_map as RecordValue);
  enforceRuleSources(bundle.rules as RecordValue[], inputs);
  manifestSetDigest(bundle.rules as RecordValue[], bundle.effective_actions as RecordValue[], value.manifest_actions as RecordValue);
  const [notBefore, validUntil, maxStaleMs] = inputWindow(value.input_windows as RecordValue[], "provenance");
  if (
    bundle.not_before !== notBefore
    || bundle.valid_until !== validUntil
    || (bundle.max_stale_ms as number) > maxStaleMs
  ) {
    throw integrity("bundle window is not the input window intersection");
  }
  const effectiveNow = value.effective_now as string;
  if (!((bundle.not_before as string) <= effectiveNow && effectiveNow < (bundle.valid_until as string))) {
    throw new ContractError("snapshot_stale", "effective_now is outside the bundle material window");
  }
  const proof: RecordValue = {
    schema: POLICY_PROVENANCE_PROOF_SCHEMA,
    contract_version: "1.0",
    scope: bundle.scope,
    policy_revision: bundle.policy_revision,
    composition_digest: bundle.composition_digest,
    rbac_inputs_digest: bundle.rbac_input_digest,
    manifest_set_digest: bundle.manifest_set_digest,
    source_digests: [...new Set(dependencies.map((dependency) => dependency.digest))],
    available_features: sortCanonical(available),
    effective_now: effectiveNow,
  };
  const canonical = canonicalize(proof);
  const proofDigest = domainDigest(POLICY_PROVENANCE_PROOF_DOMAIN, proof);
  proof.proof_digest = proofDigest;
  return accept(
    "policy_bundle_provenance_validate",
    canonical,
    proofDigest,
    "PROVENANCE",
    proof,
  );
}

// ---- S05-05: authorization data scope, delegation constraints, policy head and decision ----

const POLICY_HEAD_DOMAIN = "omni.foundation.policy-head.v1";
const POLICY_DECISION_DOMAIN = "omni.foundation.policy-decision.v1";
const AUTHORIZATION_WIDENING_FAULT_KIND = "authorization_widening";
const INJECTED_RUNTIME_FAULT_ERROR = "injected runtime evaluation fault";
// S1 fail-closed: in the AND-root branch every non-expression DataScope member
// except scope_id and scope_digest must equal the parent member.
const DATA_SCOPE_ATTENUATION_FIELDS = [
  "resource_type",
  "required_features",
  "attribute_schema_digest",
  "policy_revision",
] as const;

type DecisionFault = "none" | "widening" | "other";

interface ResolvedOperand {
  type: PolicyValueType;
  value: unknown;
  label: string;
}

export class DecisionEvaluationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DecisionEvaluationError";
  }
}

function utf8Compare(left: string, right: string): number {
  const leftBytes = encoder.encode(left);
  const rightBytes = encoder.encode(right);
  const length = Math.min(leftBytes.length, rightBytes.length);
  for (let index = 0; index < length; index += 1) {
    const leftByte = leftBytes[index] as number;
    const rightByte = rightBytes[index] as number;
    if (leftByte !== rightByte) return leftByte < rightByte ? -1 : 1;
  }
  return leftBytes.length - rightBytes.length;
}

export function sortedRuleIds(rules: readonly RecordValue[]): string[] {
  return [...new Set(rules.map((rule) => rule.rule_id as string))].sort(utf8Compare);
}

function revisionValue(value: unknown, label: string): bigint {
  if (typeof value !== "string" || !/^(?:0|[1-9][0-9]*)$/.test(value)) {
    throw invalidRequest(`${label} must be a canonical revision string`);
  }
  return BigInt(value);
}

function fieldProjectionDigestOf(projection: RecordValue): string {
  return domainDigest(generatedCatalog.field_projection_digest_domain, {
    fields: sortCanonical(projection.fields as string[]),
  });
}

// Structural normalization only: catalog feature names, canonical expression
// form and the local DataScope budget. The cross-object relations (feature
// closure and scope_digest) stay in enforceDataScopeRelations so that every
// invalid_request outranks every integrity_error inside one operation.
function normalizeDataScopeStructure(
  value: unknown,
  types: TypeMap,
  allowUnboundResourceAttribute = false,
): { scope: RecordValue; derived: Set<string> } {
  if (!isRecord(value)) throw invalidRequest("DataScope must be an object");
  const scope = structuredClone(value);
  const requiredFeatures = scope.required_features;
  if (!Array.isArray(requiredFeatures) || requiredFeatures.some((item) => typeof item !== "string")) {
    throw invalidRequest("DataScope required_features must be a string array");
  }
  if (new Set(requiredFeatures).size !== requiredFeatures.length) {
    throw invalidRequest("DataScope required_features must be unique");
  }
  validateSupportedFeatures(requiredFeatures as string[], "required_features");
  scope.expression = validateExpression(scope.expression, types, true, allowUnboundResourceAttribute);
  scope.required_features = sortCanonical(requiredFeatures as string[]);
  return { scope, derived: featureSet(scope.expression as RecordValue) };
}

export function enforceDataScopeRelations(scope: RecordValue, derived: Set<string>): void {
  const declared = new Set(scope.required_features as string[]);
  if (derived.size !== declared.size || [...derived].some((item) => !declared.has(item))) {
    throw integrity("DataScope required_features do not match the actual expression semantics");
  }
  const body = structuredClone(scope);
  delete body.scope_digest;
  if (scope.scope_digest !== domainDigest(DATA_SCOPE_DOMAIN, body)) {
    throw integrity("DataScope scope_digest does not match its body");
  }
}

// §5.1.2: a child expression may only wrap the parent inside an AND root that
// carries exactly one canonically equal member; OR wrapping and negating the
// parent are never an attenuation.
// Package-internal helper shared with context-envelope.ts; never re-exported
// from the package root.
export function expressionAttenuates(child: unknown, parent: unknown): boolean {
  if (!isRecord(child) || !isRecord(parent)) return false;
  if (child.op !== "AND" || !Array.isArray(child.args)) return false;
  const members = child.args as unknown[];
  if (members.filter((argument) => canonicalEqual(argument, parent)).length !== 1) return false;
  // Negating the parent beside its own conjunction is never an attenuation.
  return !members.some((member) => {
    if (!isRecord(member) || member.op !== "NOT" || !Array.isArray(member.args)) return false;
    return canonicalEqual((member.args as unknown[])[0], parent);
  });
}

// Package-internal helper shared with context-envelope.ts; never re-exported
// from the package root.
export function dataScopeAttenuates(parent: RecordValue | null, child: RecordValue | null): boolean {
  if (parent === null) return true;
  if (child === null) return false;
  if (canonicalEqual(parent, child)) return true;
  if (!expressionAttenuates(child.expression, parent.expression)) return false;
  return DATA_SCOPE_ATTENUATION_FIELDS.every((field) => canonicalEqual(child[field], parent[field]));
}

function constraintsAttenuate(parent: RecordValue | null, child: RecordValue | null): boolean {
  if (parent === null) return true;
  if (child === null) return false;
  if (canonicalEqual(parent, child)) return true;
  return expressionAttenuates(child, parent);
}

function projectionAttenuates(parent: RecordValue | null, child: RecordValue | null): boolean {
  if (parent === null) return true;
  if (child === null) return false;
  const allowed = new Set(parent.fields as string[]);
  return (child.fields as string[]).every((field) => allowed.has(field));
}

function referencedAttributeNames(expressions: readonly unknown[]): Set<string> {
  const names = new Set<string>();
  for (const expression of expressions) {
    if (expression === null || expression === undefined) continue;
    for (const name of resourceAttributeNames(expression)) names.add(name);
  }
  return names;
}

function executeDelegationConstraintsValidate(request: RecordValue): PolicyOperationResult {
  const operation = "delegation_constraints_validate";
  const types = validateTypeMap(request.resource_attribute_type_map);
  const effectiveNow = request.effective_now as string;
  const notBefore = (request.not_before ?? null) as string | null;
  const expiresAt = (request.expires_at ?? null) as string | null;
  // A self-contradictory window is a request shape error and outranks every relation.
  if (notBefore !== null && expiresAt !== null && notBefore > expiresAt) {
    throw invalidRequest("delegation window is self-contradictory");
  }
  const childScopeInput = request.data_scope as RecordValue | null;
  const childScopeDigest = request.data_scope_digest as string | null;
  const parentScopeInput = (request.parent_data_scope ?? null) as RecordValue | null;
  const childConstraintsInput = request.resource_constraints as RecordValue | null;
  const parentConstraintsInput = (request.parent_resource_constraints ?? null) as RecordValue | null;

  // ranks 3-5: structural normalization of every participating expression.
  const childScope = childScopeInput === null ? null : normalizeDataScopeStructure(childScopeInput, types);
  const parentScope = parentScopeInput === null ? null : normalizeDataScopeStructure(parentScopeInput, types);
  const childConstraints = childConstraintsInput === null
    ? null
    : validateExpression(childConstraintsInput, types, false);
  const parentConstraints = parentConstraintsInput === null
    ? null
    : validateExpression(parentConstraintsInput, types, false);
  const referenced = referencedAttributeNames([
    childScope?.scope.expression,
    parentScope?.scope.expression,
    childConstraints,
    parentConstraints,
  ]);
  const declared = new Set(Object.keys(types));
  if ([...referenced].some((name) => !declared.has(name))) {
    throw invalidRequest("resource_attribute_type_map is missing a referenced attribute");
  }
  // The wire vector pins an unpaired null pair to invalid_request.
  if ((childScopeInput === null) !== (childScopeDigest === null)) {
    throw invalidRequest("delegation data_scope and data_scope_digest must be paired");
  }
  if ([...declared].some((name) => !referenced.has(name))) {
    throw integrity("resource_attribute_type_map contains an unreferenced attribute");
  }

  // ranks 6-7: DataScope relations.
  if (childScope !== null) {
    enforceDataScopeRelations(childScope.scope, childScope.derived);
    if (childScopeDigest !== childScope.scope.scope_digest) {
      throw integrity("delegation data_scope_digest does not match the DataScope scope_digest");
    }
  }
  if (parentScope !== null) enforceDataScopeRelations(parentScope.scope, parentScope.derived);

  // rank 10: material time window (both members are optional).
  if (
    (notBefore !== null && effectiveNow < notBefore)
    || (expiresAt !== null && effectiveNow >= expiresAt)
  ) {
    throw new ContractError("snapshot_stale", "effective_now is outside the delegation material window");
  }

  // rank 11: the child must attenuate the parent on both scope dimensions.
  if (!dataScopeAttenuates(parentScope === null ? null : parentScope.scope, childScope === null ? null : childScope.scope)) {
    throw new ContractError("forbidden", "delegation data_scope widens the parent DataScope");
  }
  if (!constraintsAttenuate(parentConstraints, childConstraints)) {
    throw new ContractError("forbidden", "delegation resource_constraints widen the parent constraints");
  }

  const subject = {
    data_scope: childScope === null ? null : childScope.scope,
    resource_constraints: childConstraints,
  };
  return accept(operation, canonicalize(subject), null);
}

function executeAuthorizationDataScopeValidate(request: RecordValue): PolicyOperationResult {
  const operation = "authorization_data_scope_validate";
  const value = request.value as RecordValue;
  const effectiveAction = request.effective_action as RecordValue;
  const descriptor = request.resource_descriptor as RecordValue;
  const declaredFields = request.declared_fields as string[];
  const expectedInstance = request.expected_resource_instance_digest as string | null;
  const effectiveNow = request.effective_now as string;
  const types = validateTypeMap(request.resource_attribute_type_map);
  const dataScopeInput = value.data_scope as RecordValue | null;
  const dataScopeDigest = value.data_scope_digest as string | null;
  const projection = value.field_projection as RecordValue | null;
  const projectionDigest = value.field_projection_digest as string | null;

  // ranks 3-5: DataScope structure and type-map coverage.
  const normalizedScope = dataScopeInput === null ? null : normalizeDataScopeStructure(dataScopeInput, types);
  const referenced = referencedAttributeNames([normalizedScope === null ? null : normalizedScope.scope.expression]);
  const declared = new Set(Object.keys(types));
  if ([...referenced].some((name) => !declared.has(name))) {
    throw invalidRequest("resource_attribute_type_map is missing a referenced attribute");
  }

  // rank 6: every cross-object relation is integrity_error in this operation.
  const normalizedAction = normalizeEffectiveAction(effectiveAction);
  if (effectiveActionDigest(normalizedAction) !== effectiveAction.action_descriptor_digest) {
    throw integrity("EffectiveActionDescriptor action_descriptor_digest does not match its body");
  }
  if (value.action !== effectiveAction.action) {
    throw integrity("AuthorizationScope action differs from the effective action");
  }
  const resource = value.resource as RecordValue;
  if (resource.resource_type !== effectiveAction.resource_type) {
    throw integrity("AuthorizationScope resource_type differs from the effective action");
  }
  if (resource.resource_type !== descriptor.resource_type) {
    throw integrity("AuthorizationScope resource_type differs from the ResourceDescriptor");
  }
  const selector = resource.selector as RecordValue;
  if (selector.kind === "COLLECTION") {
    if (selector.resource_instance_digest !== null) {
      throw integrity("COLLECTION selector must have a null instance digest");
    }
    if (expectedInstance !== null) {
      throw integrity("COLLECTION scope cannot replace the actual instance");
    }
  } else {
    if (selector.resource_instance_digest === null) {
      throw integrity("INSTANCE selector requires a resource instance digest");
    }
    if (expectedInstance === null) {
      throw integrity("INSTANCE selector requires an independently derived instance digest");
    }
    if (selector.resource_instance_digest !== expectedInstance) {
      throw integrity("resource instance digest does not match the actual resource");
    }
    const features = descriptor.data_scope_features;
    if (!Array.isArray(features) || !features.includes(RESOURCE_INSTANCE_FEATURE)) {
      throw integrity("INSTANCE selector requires resource-instance-digest-v1");
    }
  }
  if ((dataScopeInput === null) !== (dataScopeDigest === null)) {
    throw integrity("AuthorizationScope data_scope and data_scope_digest must be paired");
  }
  if (normalizedScope !== null) {
    enforceDataScopeRelations(normalizedScope.scope, normalizedScope.derived);
    if (dataScopeDigest !== normalizedScope.scope.scope_digest) {
      throw integrity("data_scope_digest does not match the DataScope scope_digest");
    }
    if (normalizedScope.scope.resource_type !== effectiveAction.resource_type) {
      throw integrity("DataScope resource_type differs from the effective action resource type");
    }
  }
  if ((projection === null) !== (projectionDigest === null)) {
    throw integrity("field_projection and field_projection_digest must be paired");
  }
  if (projection !== null) {
    if (projectionDigest !== fieldProjectionDigestOf(projection)) {
      throw integrity("field_projection_digest does not match the projection");
    }
    if ((projection.fields as string[]).some((field) => !declaredFields.includes(field))) {
      throw integrity("AuthorizationScope projects an undeclared field");
    }
  }
  if ([...declared].some((name) => !referenced.has(name))) {
    throw integrity("resource_attribute_type_map contains an unused attribute");
  }

  // rank 10: the authorization deadline is a half-open window.
  if (!(effectiveNow < (value.not_after as string))) {
    throw new ContractError("snapshot_stale", "effective_now is outside the authorization material window");
  }

  // rank 11: the scope must not be weaker than the signed action context.
  if ((CATEGORY_RANK[value.effective_freshness_class as string] as number)
    < (CATEGORY_RANK[effectiveAction.effective_category as string] as number)) {
    throw new ContractError("forbidden", "AuthorizationScope lowers the effective freshness class");
  }
  if (effectiveAction.effective_category === "CRITICAL_APPROVAL" && value.approval_required !== true) {
    throw new ContractError("forbidden", "CRITICAL_APPROVAL scope must require approval");
  }

  const normalized = structuredClone(value);
  if (normalizedScope !== null) normalized.data_scope = normalizedScope.scope;
  if (projection !== null) {
    (normalized.field_projection as RecordValue).fields = sortCanonical(projection.fields as string[]);
  }
  return accept(
    operation,
    canonicalize(normalized),
    domainDigest(generatedCatalog.authorization_scope_digest_domain, normalized),
  );
}

function headDigestOf(head: RecordValue): string {
  const body = structuredClone(head);
  delete body.head_digest;
  delete body.head_signatures;
  return domainDigest(POLICY_HEAD_DOMAIN, body);
}

function cursorParts(cursor: unknown): { scopeKey: string; sequence: bigint } {
  if (typeof cursor !== "string" || !cursor.startsWith("rev:")) {
    throw invalidRequest("revocation_cursor is not canonical");
  }
  const separator = cursor.lastIndexOf(":");
  if (separator < "rev:".length) throw invalidRequest("revocation_cursor is not canonical");
  return {
    scopeKey: cursor.slice("rev:".length, separator),
    sequence: revisionValue(cursor.slice(separator + 1), "revocation_cursor sequence"),
  };
}

function enforceHeadRelations(head: RecordValue, scope: RecordValue, label: string): void {
  if (head.head_digest !== headDigestOf(head)) {
    throw integrity(`${label} head_digest does not match its body`);
  }
  const dependencies = head.policy_dependencies as RecordValue[];
  if (head.composition_digest !== compositionDigestOf(
    dependencies,
    head.rbac_compiler_owner,
    head.rbac_compiler_revision,
    head.rbac_compiler_version,
    scope,
  )) {
    throw integrity(`${label} composition_digest does not match its preimage`);
  }
  dependencyLayer(dependencies, scope);
  if (cursorParts(head.revocation_cursor).scopeKey !== scope.scope_key) {
    throw integrity(`${label} revocation_cursor scope differs from the head scope`);
  }
}

function executePolicyHeadValidate(request: RecordValue): PolicyOperationResult {
  const operation = "policy_head_validate";
  const value = request.value as RecordValue;
  const bundle = (request.bundle ?? null) as RecordValue | null;
  const checkpoint = (request.checkpoint ?? null) as RecordValue | null;
  const previous = (request.previous ?? null) as RecordValue | null;

  // rank 3: every participating scope must be self-consistent before any relation work.
  const scope = validatePolicyScope(value.scope);
  for (const dependency of value.policy_dependencies as RecordValue[]) validatePolicyScope(dependency.scope);
  const previousScope = previous === null ? null : validatePolicyScope(previous.scope);
  if (previous !== null) {
    for (const dependency of previous.policy_dependencies as RecordValue[]) validatePolicyScope(dependency.scope);
  }
  if (bundle !== null) validatePolicyScope(bundle.scope);
  if (checkpoint !== null && checkpoint.scope !== undefined) validatePolicyScope(checkpoint.scope);

  // rank 6: self digests, dependency layers, cursor scope, bundle and checkpoint bindings.
  enforceHeadRelations(value, scope, "PolicyHead");
  if (previous !== null && previousScope !== null) enforceHeadRelations(previous, previousScope, "previous PolicyHead");
  if (bundle !== null) {
    for (const field of [
      "scope",
      "policy_revision",
      "content_digest",
      "composition_digest",
      "rbac_compiler_owner",
      "rbac_compiler_version",
      "rbac_compiler_revision",
      "policy_dependencies",
    ]) {
      if (!canonicalEqual(bundle[field], value[field])) {
        throw integrity(`bundle ${field} differs from the head`);
      }
    }
  }
  if (checkpoint !== null) {
    for (const field of [
      "composition_digest",
      "rbac_compiler_owner",
      "rbac_compiler_version",
      "rbac_compiler_revision",
      "policy_dependencies",
      "content_digest",
      "policy_revision",
      "scope",
    ]) {
      if (!Object.hasOwn(checkpoint, field)) continue;
      if (!canonicalEqual(checkpoint[field], value[field])) {
        throw integrity(`checkpoint ${field} differs from the head`);
      }
    }
  }

  // rank 9: head transition and monotonic bindings.
  if (previous !== null && previousScope !== null) {
    const valueRevision = revisionValue(value.head_revision, "head_revision");
    const previousRevision = revisionValue(previous.head_revision, "previous head_revision");
    if (valueRevision === previousRevision) {
      // Same revision is an idempotent replay only for a complete canonical match.
      if (!canonicalEqual(value, previous)) {
        throw new ContractError("revision_conflict", "same head_revision carries a different head");
      }
    } else if (valueRevision !== previousRevision + 1n) {
      throw new ContractError("revision_conflict", "head_revision must advance by exactly one");
    }
    if (!sameScope(scope, previousScope)) {
      throw new ContractError("revision_conflict", "head scope differs from the previous head");
    }
    const valuePolicy = revisionValue(value.policy_revision, "policy_revision");
    const previousPolicy = revisionValue(previous.policy_revision, "previous policy_revision");
    if (valuePolicy < previousPolicy) {
      throw new ContractError("revision_conflict", "policy_revision must not decrease");
    }
    if (valuePolicy === previousPolicy) {
      if (value.content_digest !== previous.content_digest) {
        throw new ContractError("revision_conflict", "same policy_revision carries a different content_digest");
      }
      for (const field of [
        "composition_digest",
        "rbac_compiler_owner",
        "rbac_compiler_version",
        "rbac_compiler_revision",
        "policy_dependencies",
      ]) {
        if (!canonicalEqual(value[field], previous[field])) {
          throw new ContractError("revision_conflict", `same policy_revision carries a different ${field}`);
        }
      }
    }
    if (revisionValue(value.rbac_compiler_revision, "rbac_compiler_revision")
      < revisionValue(previous.rbac_compiler_revision, "previous rbac_compiler_revision")) {
      throw new ContractError("revision_conflict", "rbac_compiler_revision must not decrease");
    }
    if (cursorParts(value.revocation_cursor).sequence < cursorParts(previous.revocation_cursor).sequence) {
      throw new ContractError("revision_conflict", "revocation_cursor must not decrease");
    }
    if ((value.updated_at as string) < (previous.updated_at as string)) {
      throw new ContractError("revision_conflict", "updated_at must not decrease");
    }
  }

  return accept(operation, canonicalize(value), headDigestOf(value));
}

export function normalizeDecisionRule(rule: RecordValue, types: TypeMap): { rule: RecordValue; derived: Set<string> | null } {
  const {
    actions,
    resource_types,
    conditions,
    data_scope,
    field_projection,
    module_ids,
    required_features,
    ...rest
  } = rule;
  const normalized: RecordValue = {
    ...structuredClone(rest),
    actions: sortCanonical(actions as string[]),
    resource_types: sortCanonical(resource_types as string[]),
    conditions: conditions === null ? null : validateExpression(conditions, types, false),
    data_scope: null,
    field_projection: normalizeFieldProjection(field_projection),
    module_ids: module_ids === undefined ? [] : sortCanonical(module_ids as string[]),
    required_features: sortCanonical(required_features as string[]),
  };
  let derived: Set<string> | null = null;
  if (data_scope !== null) {
    const structure = normalizeDataScopeStructure(data_scope, types);
    normalized.data_scope = structure.scope;
    derived = structure.derived;
  }
  validatePolicyScope(normalized.source_scope);
  return { rule: normalized, derived };
}

// B1-B: the declared rule features must cover every derived feature.
export function enforceDecisionRuleFeatures(rule: RecordValue): void {
  const declared = new Set(rule.required_features as string[]);
  const derived = ruleDerivedFeatures(rule);
  if ([...derived].some((feature) => !declared.has(feature))) {
    throw integrity("rule required_features do not cover the derived rule features");
  }
}

export function normalizeDecisionBaseline(baseline: RecordValue): {
  dataScope: RecordValue | null;
  projection: RecordValue | null;
  derived: Set<string> | null;
} {
  const dataScopeInput = baseline.data_scope as RecordValue | null;
  // The baseline is an external scope: its attributes are not bound to the
  // request type map, so the structural pass runs with unbound attributes.
  const structure = dataScopeInput === null ? null : normalizeDataScopeStructure(dataScopeInput, {}, true);
  const projectionInput = baseline.field_projection as RecordValue | null;
  return {
    dataScope: structure === null ? null : structure.scope,
    projection: projectionInput === null ? null : { fields: sortCanonical(projectionInput.fields as string[]) },
    derived: structure === null ? null : structure.derived,
  };
}

export function enforceBaselineRelations(baseline: RecordValue, normalized: {
  dataScope: RecordValue | null;
  projection: RecordValue | null;
  derived: Set<string> | null;
}): void {
  const dataScopeDigest = baseline.data_scope_digest as string | null;
  const projectionDigest = baseline.field_projection_digest as string | null;
  if ((normalized.dataScope === null) !== (dataScopeDigest === null)) {
    throw integrity("authorization_baseline data_scope and data_scope_digest must be paired");
  }
  if (normalized.dataScope !== null && normalized.derived !== null) {
    enforceDataScopeRelations(normalized.dataScope, normalized.derived);
    if (dataScopeDigest !== normalized.dataScope.scope_digest) {
      throw integrity("authorization_baseline data_scope_digest does not match the DataScope scope_digest");
    }
  }
  if ((normalized.projection === null) !== (projectionDigest === null)) {
    throw integrity("authorization_baseline field_projection and field_projection_digest must be paired");
  }
  if (normalized.projection !== null && projectionDigest !== fieldProjectionDigestOf(normalized.projection)) {
    throw integrity("authorization_baseline field_projection_digest does not match the projection");
  }
}

function decisionAttribute(
  operand: RecordValue,
  environment: RecordValue,
  types: TypeMap,
): { present: boolean; value: unknown; declared: PolicyValueType; label: string } {
  const source = operand.source as string;
  const name = operand.name as string;
  const label = `${source}.${name}`;
  if (source === "RESOURCE_ATTRIBUTE") {
    const declared = types[name];
    if (declared === undefined) throw invalidRequest(`RESOURCE_ATTRIBUTE is not declared: ${name}`);
    const attributes = (environment.resource_attribute ?? {}) as RecordValue;
    return { present: Object.hasOwn(attributes, name), value: attributes[name], declared, label };
  }
  const declared = ATTRIBUTE_TYPES[source]?.[name];
  if (declared === undefined) throw invalidRequest(`attribute source/name is not whitelisted: ${label}`);
  const actor = environment.actor as RecordValue;
  const caller = environment.caller as RecordValue;
  const requestEnvironment = environment.request as RecordValue;
  const tenant = (environment.tenant ?? null) as RecordValue | null;
  if (source === "ACTOR" && name === "user_id") return { present: true, value: actor.user_id, declared, label };
  if (source === "ACTOR" && name === "org_unit_ids") {
    return { present: Array.isArray(actor.org_unit_ids), value: actor.org_unit_ids, declared, label };
  }
  if (source === "TENANT" && name === "tenant_id") {
    return { present: tenant !== null, value: tenant === null ? null : tenant.tenant_id, declared, label };
  }
  if (source === "CALLER" && name === "caller_id") return { present: true, value: caller.caller_id, declared, label };
  if (source === "REQUEST" && (name === "action" || name === "resource_type")) {
    return { present: true, value: requestEnvironment[name], declared, label };
  }
  // ACTOR.actor_kind, ACTOR.membership_id, DELEGATION.*, CALLER.client_id,
  // REQUEST.operation_digest, REQUEST.request_id and RESOURCE_INSTANCE.digest
  // are not part of the decision environment and stay missing.
  return { present: false, value: null, declared, label };
}

function runtimeValueMatches(declared: PolicyValueType, value: unknown): boolean {
  if (declared === "STRING" || declared === "TIME") return typeof value === "string";
  if (declared === "NUMBER") return typeof value === "number" && Number.isFinite(value);
  if (declared === "BOOLEAN") return typeof value === "boolean";
  if (declared === "STRING_SET") {
    return Array.isArray(value)
      && value.every((item) => typeof item === "string")
      && new Set(value).size === value.length;
  }
  return false;
}

function evaluateOperand(operand: RecordValue, environment: RecordValue, types: TypeMap): ResolvedOperand {
  if (typeof operand.op === "string") {
    return { type: "BOOLEAN", value: evaluateExpression(operand, environment, types), label: "expression" };
  }
  if (operand.kind === "ATTR") {
    const resolved = decisionAttribute(operand, environment, types);
    if (!resolved.present) throw new DecisionEvaluationError(`attribute value is missing: ${resolved.label}`);
    if (resolved.value === null) return { type: resolved.declared, value: null, label: resolved.label };
    if (!runtimeValueMatches(resolved.declared, resolved.value)) {
      throw new DecisionEvaluationError(`attribute value type mismatch: ${resolved.label}`);
    }
    return { type: resolved.declared, value: resolved.value, label: resolved.label };
  }
  return { type: operand.type as PolicyValueType, value: operand.value, label: "literal" };
}

function evaluateBooleanOperand(operand: RecordValue, environment: RecordValue, types: TypeMap): boolean {
  if (typeof operand.op === "string") return evaluateExpression(operand, environment, types);
  const resolved = evaluateOperand(operand, environment, types);
  if (resolved.value === null) throw new DecisionEvaluationError(`null operand: ${resolved.label}`);
  if (typeof resolved.value !== "boolean") {
    throw new DecisionEvaluationError(`attribute value type mismatch: ${resolved.label}`);
  }
  return resolved.value;
}

function requireOperands(left: ResolvedOperand, right: ResolvedOperand): void {
  if (left.value === null) throw new DecisionEvaluationError(`null operand: ${left.label}`);
  if (right.value === null) throw new DecisionEvaluationError(`null operand: ${right.label}`);
}

function compareOperands(type: PolicyValueType, left: unknown, right: unknown): number {
  if (type === "NUMBER") {
    const leftNumber = left as number;
    const rightNumber = right as number;
    return leftNumber < rightNumber ? -1 : leftNumber > rightNumber ? 1 : 0;
  }
  if (type === "TIME" || type === "STRING") {
    const leftText = left as string;
    const rightText = right as string;
    return leftText < rightText ? -1 : leftText > rightText ? 1 : 0;
  }
  throw new DecisionEvaluationError("operand comparison is not supported");
}

function operandsEqual(type: PolicyValueType, left: unknown, right: unknown): boolean {
  if (type === "STRING_SET") return canonicalEqual(sortCanonical(left as string[]), sortCanonical(right as string[]));
  return left === right;
}

export function evaluateExpression(expression: RecordValue, environment: RecordValue, types: TypeMap): boolean {
  const op = expression.op as string;
  const args = expression.args as RecordValue[];
  if (op === "AND" || op === "OR") {
    // Every operand is evaluated: a short circuit must never hide an evaluation error.
    const values = args.map((argument) => evaluateBooleanOperand(argument, environment, types));
    return op === "AND" ? values.every((value) => value) : values.some((value) => value);
  }
  if (op === "NOT") return !evaluateBooleanOperand(args[0] as RecordValue, environment, types);
  if (op === "EXISTS") {
    const resolved = evaluateOperand(args[0] as RecordValue, environment, types);
    return resolved.value !== null;
  }
  const left = evaluateOperand(args[0] as RecordValue, environment, types);
  const right = evaluateOperand(args[1] as RecordValue, environment, types);
  requireOperands(left, right);
  if (op === "EQ") return operandsEqual(left.type, left.value, right.value);
  if (op === "NE") return !operandsEqual(left.type, left.value, right.value);
  if (op === "IN" || op === "NOT_IN") {
    const member = (right.value as string[]).includes(left.value as string);
    return op === "IN" ? member : !member;
  }
  if (op === "LT" || op === "LE" || op === "GT" || op === "GE") {
    const order = compareOperands(left.type, left.value, right.value);
    if (op === "LT") return order < 0;
    if (op === "LE") return order <= 0;
    if (op === "GT") return order > 0;
    return order >= 0;
  }
  if (op === "TIME_BEFORE") return compareOperands("TIME", left.value, right.value) < 0;
  if (op === "TIME_AFTER") return compareOperands("TIME", left.value, right.value) > 0;
  if (op === "STARTS_WITH") return (left.value as string).startsWith(right.value as string);
  if (op === "ENDS_WITH") return (left.value as string).endsWith(right.value as string);
  if (op === "CONTAINS") {
    if (left.type === "STRING_SET") return (left.value as string[]).includes(right.value as string);
    return (left.value as string).includes(right.value as string);
  }
  throw invalidRequest(`Policy operator is not whitelisted: ${op}`);
}

export function conditionInstructions(expression: RecordValue): number {
  const args = expression.args as RecordValue[];
  let total = 2 + args.length;
  for (const operand of args) {
    if (typeof operand.op === "string") total += conditionInstructions(operand);
    else if (operand.kind === "ATTR") total += 1;
    else if (operand.type === "STRING_SET") total += 1 + (operand.value as string[]).length;
    else total += 1;
  }
  return total;
}

function principalSelectorMatches(
  selector: RecordValue | null,
  environment: RecordValue,
  effectiveNow: string,
): boolean {
  if (selector === null) return true;
  const kind = selector.kind as string;
  const target = selector.value as string;
  if (kind === "USER_ID") return (environment.actor as RecordValue).user_id === target;
  // The decision environment carries neither a membership id nor a principal digest.
  if (kind === "MEMBERSHIP_ID" || kind === "PRINCIPAL_DIGEST") return false;
  if (kind === "ORG_UNIT_ID") {
    const actor = environment.actor as RecordValue;
    if (actor.membership_active !== true) return false;
    if (!Array.isArray(actor.org_unit_ids) || !(actor.org_unit_ids as string[]).includes(target)) return false;
    const orgUnit = (environment.org_unit ?? null) as RecordValue | null;
    if (orgUnit === null) return false;
    if (orgUnit.org_unit_id !== target) return false;
    if (orgUnit.state !== "ACTIVE") return false;
    const tenant = (environment.tenant ?? null) as RecordValue | null;
    if (tenant === null || orgUnit.tenant_id !== tenant.tenant_id) return false;
    return withinTimeWindow(orgUnit.not_before, orgUnit.expires_at, effectiveNow);
  }
  return false;
}

function decisionRuleApplies(rule: RecordValue, environment: RecordValue, effectiveNow: string): boolean {
  const requestEnvironment = environment.request as RecordValue;
  if (!(rule.actions as string[]).includes(requestEnvironment.action as string)) return false;
  if (!(rule.resource_types as string[]).includes(requestEnvironment.resource_type as string)) return false;
  // A non-empty module_ids list can never be satisfied by this request shape.
  if ((rule.module_ids as string[]).length > 0) return false;
  if (!withinTimeWindow(rule.not_before, rule.expires_at, effectiveNow)) return false;
  return principalSelectorMatches(rule.principal_selector as RecordValue | null, environment, effectiveNow);
}

export function intersectAllowProjections(rules: readonly RecordValue[]): RecordValue | null {
  const restricted = rules
    .map((rule) => rule.field_projection as RecordValue | null)
    .filter((projection): projection is RecordValue => projection !== null);
  if (restricted.length === 0) return null;
  let fields = restricted[0]?.fields as string[];
  for (const projection of restricted.slice(1)) {
    const allowed = new Set(projection.fields as string[]);
    fields = fields.filter((field) => allowed.has(field));
  }
  return { fields: sortCanonical([...new Set(fields)]) };
}

export function decisionDataScopes(rules: readonly RecordValue[]): RecordValue[] {
  const seen = new Set<string>();
  const scopes: RecordValue[] = [];
  for (const rule of rules) {
    const dataScope = rule.data_scope as RecordValue | null;
    if (dataScope === null) continue;
    const key = canonicalHex(dataScope);
    if (seen.has(key)) continue;
    seen.add(key);
    scopes.push(dataScope);
  }
  return sortCanonical(scopes);
}

export function baselineWidened(
  baseline: RecordValue,
  normalized: { dataScope: RecordValue | null; projection: RecordValue | null },
  rule: RecordValue,
  bundle: RecordValue,
  environment: RecordValue,
): boolean {
  const requestEnvironment = environment.request as RecordValue;
  if (requestEnvironment.action !== baseline.action) return true;
  if (requestEnvironment.resource_type !== (baseline.resource as RecordValue).resource_type) return true;
  if (!dataScopeAttenuates(normalized.dataScope, rule.data_scope as RecordValue | null)) return true;
  if (!projectionAttenuates(normalized.projection, rule.field_projection as RecordValue | null)) return true;
  const ruleExpiry = rule.expires_at as string | null;
  const deadline = ruleExpiry === null || (bundle.valid_until as string) < ruleExpiry
    ? (bundle.valid_until as string)
    : ruleExpiry;
  return deadline > (baseline.not_after as string);
}

function readInjectedFault(reader: (() => unknown) | null): DecisionFault {
  if (reader === null) return "none";
  let fault: unknown;
  try {
    fault = reader();
  } catch {
    return "other";
  }
  if (fault === null || fault === undefined) return "none";
  if (typeof fault === "string") return fault.length === 0 ? "none" : "other";
  if (isRecord(fault) && fault.kind === AUTHORIZATION_WIDENING_FAULT_KIND) return "widening";
  return "other";
}

function acceptDecision(
  operation: string,
  canonical: Uint8Array,
  decision: string,
  matchedRuleIds: readonly string[],
  digest: string,
): PolicyOperationResult {
  const result: RecordValue = {
    accepted: true,
    canonical_hex: bytesToHex(canonical),
    decision,
    digest,
    error_code: null,
    matched_rule_ids: [...matchedRuleIds],
    operation,
    proof_kind: null,
    provenance_proof: null,
    suppressed_effects: [],
    value: decision,
  };
  if (!resultValidator(result)) {
    const first = resultValidator.errors?.[0];
    throw invalidRequest(
      `generated accepted PolicyOperationResult schema rejected the result at ${first?.instancePath || "<root>"}`,
    );
  }
  return result as PolicyOperationResult;
}

function executePolicyDecision(request: RecordValue, faultReader: (() => unknown) | null): PolicyOperationResult {
  const operation = "policy_decision";
  const environment = request.environment as RecordValue;
  const effectiveNow = request.effective_now as string;
  const types = validateTypeMap(request.resource_attribute_type_map);
  const bundle = request.value as RecordValue;
  const baselineInput = (request.authorization_baseline ?? null) as RecordValue | null;

  // ranks 3-5: every structural normalization runs before any relation work.
  validateSupportedFeatures(bundle.required_features as string[], "required_features");
  const inputRules = bundle.rules as RecordValue[];
  for (const rule of inputRules) validateSupportedFeatures(rule.required_features as string[], "rule required_features");
  const scope = validatePolicyScope(bundle.scope);
  const inputDependencies = bundle.policy_dependencies as RecordValue[];
  for (const dependency of inputDependencies) validatePolicyScope(dependency.scope);
  const normalizedRules = inputRules.map((rule) => normalizeDecisionRule(rule, types));
  const rules = normalizedRules.map((entry) => entry.rule);
  rejectByteIdenticalRules(rules);
  const inputDescriptors = bundle.effective_actions as RecordValue[];
  const descriptors = inputDescriptors.map((descriptor) => normalizeEffectiveAction(descriptor));
  rejectByteIdenticalDescriptors(descriptors);
  const baseline = baselineInput === null ? null : normalizeDecisionBaseline(baselineInput);

  // rank 6: scope layer and rule provenance.
  const dependencies = dependencyLayer(inputDependencies, scope);
  const orderedRules = sortCanonical(rules);
  enforceDependencyScopes(orderedRules, dependencies);

  // rank 7: digest preimages.
  if (bundle.composition_digest !== compositionDigestOf(
    dependencies,
    bundle.rbac_compiler_owner,
    bundle.rbac_compiler_revision,
    bundle.rbac_compiler_version,
    scope,
  )) {
    throw integrity("composition_digest does not match its preimage");
  }
  for (const entry of normalizedRules) {
    if (entry.rule.data_scope !== null) {
      enforceDataScopeRelations(entry.rule.data_scope as RecordValue, entry.derived as Set<string>);
    }
  }
  const orderedDescriptors = sortCanonical(descriptors.map((descriptor) => normalizeDescriptorVerified(descriptor)));
  if (bundle.manifest_set_digest !== manifestSetDigest(orderedRules, orderedDescriptors)) {
    throw integrity("manifest_set_digest does not match the referenced action set");
  }
  const requiredFeatures = bundleRequiredFeatures(orderedRules, orderedDescriptors);
  const normalizedBundle: RecordValue = {
    ...structuredClone(bundle),
    scope,
    policy_dependencies: dependencies,
    rules: orderedRules,
    effective_actions: orderedDescriptors,
    required_features: requiredFeatures,
  };
  const body = structuredClone(normalizedBundle);
  delete body.content_digest;
  delete body.content_signatures;
  if (bundle.content_digest !== domainDigest(POLICY_BUNDLE_DOMAIN, body)) {
    throw integrity("content_digest does not match the bundle body");
  }
  if (baseline !== null) enforceBaselineRelations(baselineInput as RecordValue, baseline);

  // rank 8: object relations.
  rejectBundleRuleIdentities(rules);
  if (new Set(inputDescriptors.map((descriptor) => descriptor.action)).size !== inputDescriptors.length) {
    throw integrity("PolicyBundle effective_actions contain duplicate actions");
  }
  for (const rule of orderedRules) enforceDecisionRuleFeatures(rule);
  if (!canonicalEqual(sortCanonical(bundle.required_features as string[]), requiredFeatures)) {
    throw integrity("bundle required_features do not match rule and action semantics");
  }
  if (!((bundle.not_before as string) < (bundle.valid_until as string))) {
    throw integrity("PolicyBundle time window is empty");
  }
  for (const rule of orderedRules) {
    if (rule.not_before !== null && (rule.not_before as string) < (bundle.not_before as string)) {
      throw integrity("rule not_before is earlier than the bundle window");
    }
    if (rule.expires_at !== null && (rule.expires_at as string) > (bundle.valid_until as string)) {
      throw integrity("rule expires_at is later than the bundle window");
    }
  }
  const requestEnvironment = environment.request as RecordValue;
  const target = orderedDescriptors.find((descriptor) => descriptor.action === requestEnvironment.action);
  if (target === undefined) {
    throw integrity("request action has no EffectiveActionDescriptor");
  }
  const effectiveCategory = target.effective_category as string;
  const approvalRequired = effectiveCategory === "CRITICAL_APPROVAL";

  // rank 9: DataScope provenance binds every rule to the bundle revision.
  for (const rule of orderedRules) {
    const dataScope = rule.data_scope as RecordValue | null;
    if (dataScope !== null && dataScope.policy_revision !== bundle.policy_revision) {
      throw new ContractError(
        "revision_conflict",
        "rule DataScope policy_revision differs from the bundle policy_revision",
      );
    }
  }

  // rank 10: material time window.
  if (!((bundle.not_before as string) <= effectiveNow && effectiveNow < (bundle.valid_until as string))) {
    throw new ContractError("snapshot_stale", "effective_now is outside the bundle material window");
  }

  // Rule matching. Conditions of applicable rules are evaluated in canonical
  // order; the first error is kept but evaluation continues so that rank 11
  // can still observe the matched ALLOW rules.
  const matched: RecordValue[] = [];
  let evaluationError: string | null = null;
  let instructions = 0;
  const maxInstructions = request.max_instructions as number;
  const maxDurationMs = request.max_duration_ms as number;
  const applicableRules = orderedRules.filter((rule) => decisionRuleApplies(rule, environment, effectiveNow));
  const evaluationStartedAt = performance.now();
  for (const rule of applicableRules) {
    if (rule.conditions === null) {
      matched.push(rule);
    } else {
      instructions += conditionInstructions(rule.conditions as RecordValue);
      if (instructions > maxInstructions) {
        evaluationError = "evaluation instruction budget exceeded";
        break;
      }
      try {
        if (evaluateExpression(rule.conditions as RecordValue, environment, types)) matched.push(rule);
      } catch (error) {
        if (!(error instanceof DecisionEvaluationError)) throw error;
        if (evaluationError === null) evaluationError = error.message;
      }
    }
    // Never truncate a rule expression. Once it completes, a duration overrun
    // stops before the next rule while rank 11 keeps this match.
    if (performance.now() - evaluationStartedAt > maxDurationMs) {
      evaluationError = "evaluation duration budget exceeded";
      break;
    }
  }
  if (
    evaluationError !== "evaluation instruction budget exceeded"
    && performance.now() - evaluationStartedAt > maxDurationMs
  ) {
    // The final rule may complete before the overrun becomes observable.
    evaluationError = "evaluation duration budget exceeded";
  }

  // rank 11: every matched ALLOW rule must stay inside the baseline.
  const allowRules = matched.filter((rule) => rule.effect === "ALLOW");
  if (baselineInput !== null && baseline !== null) {
    for (const rule of allowRules) {
      if (baselineWidened(baselineInput, baseline, rule, bundle, environment)) {
        throw new ContractError("forbidden", "the effective authorization widens the authorization_baseline");
      }
    }
  }

  // Fault injection point after rank 11 and before rank 12 (conformance only).
  const fault = readInjectedFault(faultReader);
  if (fault === "widening") {
    throw new ContractError("forbidden", "injected authorization widening");
  }

  const buildResult = (
    decision: string,
    error: string | null,
    matchedRuleIds: readonly string[],
    dataScopes: readonly RecordValue[],
    projection: RecordValue | null,
  ): PolicyOperationResult => {
    const subject = {
      approval_required: approvalRequired,
      composition_digest: bundle.composition_digest,
      content_digest: bundle.content_digest,
      data_scopes: [...dataScopes],
      decision,
      effective_category: effectiveCategory,
      error,
      field_projection: projection,
      matched_rule_ids: [...matchedRuleIds],
      policy_revision: bundle.policy_revision,
    };
    return acceptDecision(
      operation,
      canonicalize(subject),
      decision,
      matchedRuleIds,
      domainDigest(POLICY_DECISION_DOMAIN, subject),
    );
  };

  // rank 12: an evaluation error, an injected fault or a clean decision.
  if (fault === "other") {
    return buildResult("DENY", INJECTED_RUNTIME_FAULT_ERROR, [], [], null);
  }
  if (evaluationError !== null) {
    return buildResult("DENY", evaluationError, [], [], null);
  }

  const effects = new Set(matched.map((rule) => rule.effect as string));
  let decision = "DENY";
  if (effects.has("DENY")) decision = "DENY";
  else if (effects.has("APPROVAL_REQUIRED")) decision = "APPROVAL_REQUIRED";
  else if (effects.has("ALLOW")) decision = approvalRequired ? "APPROVAL_REQUIRED" : "ALLOW";
  return buildResult(
    decision,
    null,
    sortedRuleIds(matched),
    decisionDataScopes(allowRules),
    intersectAllowProjections(allowRules),
  );
}

function executeValidated(
  request: RecordValue,
  faultReader: (() => unknown) | null = null,
): PolicyOperationResult {
  const operation = request.operation as string;
  const attributes: Readonly<Record<string, PolicyValueType>> = {};
  if (operation === "policy_scope_validate") {
    return accept(operation, canonicalize(validatePolicyScope(request.value)));
  }
  if (operation === "policy_expr_validate") {
    return accept(operation, canonicalize(validateExpression(request.value, attributes, false, true)));
  }
  if (operation === "hook_expression_validate") {
    const normalized = request.value === true
      ? true
      : validateExpression(request.value, attributes, false, true);
    return accept(operation, canonicalize(normalized));
  }
  if (operation === "data_scope_validate") {
    const { scope } = validateDataScopeWithMap(request);
    if (typeof scope.scope_digest !== "string") throw invalidRequest("DataScope scope_digest is invalid");
    return accept(operation, canonicalize(scope), scope.scope_digest);
  }
  if (operation === "data_scope_digest") {
    const { scope } = validateDataScopeWithMap(request);
    if (typeof scope.scope_digest !== "string") throw invalidRequest("DataScope scope_digest is invalid");
    return accept(operation, canonicalize(scope), scope.scope_digest);
  }
  if (operation === "data_scope_compile") {
    const material = compileDataScope(request);
    return accept(operation, material.canonical, material.digest);
  }
  if (operation === "policy_source_digest") return executePolicySourceDigest(request);
  if (operation === "policy_composition_digest") return executePolicyCompositionDigest(request);
  if (operation === "policy_rbac_inputs_digest") return executePolicyRbacInputsDigest(request);
  if (operation === "policy_rbac_compile") return executePolicyRbacCompile(request);
  if (operation === "policy_fragment_digest") return executePolicyFragmentDigest(request);
  if (operation === "policy_bundle_self_validate") return executePolicyBundleSelfValidate(request);
  if (operation === "policy_bundle_compile") return executePolicyBundleCompile(request);
  if (operation === "policy_bundle_provenance_validate") return executePolicyBundleProvenanceValidate(request);
  if (operation === "authorization_data_scope_validate") return executeAuthorizationDataScopeValidate(request);
  if (operation === "delegation_constraints_validate") return executeDelegationConstraintsValidate(request);
  if (operation === "policy_head_validate") return executePolicyHeadValidate(request);
  if (operation === "policy_decision") return executePolicyDecision(request, faultReader);
  throw invalidRequest(`operation is not callable in ${CURRENT_STAGE}: ${operation}`);
}

/**
 * Builds a Policy dispatcher that runs the same schema, budget and routing
 * path as the public entry. `beforeExecution` runs after schema,
 * aggregate-structure and budget validation and before any semantic
 * evaluation; a non-ContractError it raises is mapped to `internal` by the
 * existing error mapping. The package root exports `executePolicyOperation`,
 * which delegates to a default instance built without a callback. This
 * factory is not re-exported from `index.ts`:
 * only modules reserved for tests that are excluded from the npm package
 * build their own instance, and it installs or shares no state.
 *
 * `afterAuthorization` is the second, policy_decision-only injection point:
 * it runs after the authorization-widening rank and before the runtime
 * evaluation rank, and its return value is the injected fault. A structured
 * `{kind: "authorization_widening"}` fault rejects with `forbidden`; any other
 * non-empty fault produces the accepted rank-12 DENY with the fixed
 * `injected runtime evaluation fault` error. When it is omitted, a
 * policy_decision request defers `beforeExecution` to the same point instead,
 * so the string fault entry keeps working without masking ranks 1-11.
 */
export function createPolicyOperationDispatcher(
  beforeExecution: () => void = () => undefined,
  afterAuthorization: (() => unknown) | null = null,
): (rawBytes: Uint8Array) => PolicyOperationResult {
  return (rawBytes: Uint8Array): PolicyOperationResult => {
    if (!(rawBytes instanceof Uint8Array)) {
      throw new TypeError("executePolicyOperation accepts raw UTF-8 bytes only");
    }
    const startedAt = performance.now();
    try {
      // Policy requests enforce the RFC 8785 safe range on the parsed number value.
      const parsed = parseJson(rawBytes, { safeNumberRange: true });
      if (!isRecord(parsed)) throw invalidRequest("PolicyOperationRequest must be an object");
      const operation = parsed.operation;
      if (typeof operation !== "string" || !STAGE_OPERATIONS.has(operation)) {
        throw invalidRequest(
          `operation is not callable in ${CURRENT_STAGE}: ${typeof operation === "string" ? operation : "<non-string>"}`,
        );
      }
      if (!requestValidator(parsed)) {
        const first = requestValidator.errors?.[0];
        throw invalidRequest(
          `PolicyOperationRequest validation failed at ${first?.instancePath || "<root>"}: ${first?.message || "invalid value"}`,
        );
      }
      enforceAggregateStructure(rawBytes, parsed);
      enforceAggregateDeadline(startedAt);
      let faultReader: (() => unknown) | null = null;
      if (parsed.operation === "policy_decision") {
        faultReader = afterAuthorization ?? (() => {
          beforeExecution();
          return null;
        });
      } else {
        beforeExecution();
      }
      const result = executeValidated(parsed, faultReader);
      enforceAggregateDeadline(startedAt);
      return result;
    } catch (error) {
      // A rejected result carries the identity found by the bounded raw-prefix scan
      // when it names a catalog operation; every other case is the schema-valid
      // "unknown" sentinel. Nothing is routed or executed on this path.
      const identity = topLevelOperationIdentity(rawBytes);
      const operation = identity !== null && TARGET_OPERATIONS.has(identity) ? identity : "unknown";
      if (error instanceof ContractError) return reject(operation, error.error_code);
      return reject(operation, "internal");
    }
  };
}

const executePolicyOperationWithoutHook = createPolicyOperationDispatcher();

export function executePolicyOperation(rawBytes: Uint8Array): PolicyOperationResult {
  return executePolicyOperationWithoutHook(rawBytes);
}
