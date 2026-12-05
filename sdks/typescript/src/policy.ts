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
type PolicyValueType = "STRING" | "NUMBER" | "BOOLEAN" | "TIME" | "STRING_SET";
type ExpressionValueType = PolicyValueType | "UNBOUND";

const CURRENT_STAGE = "S05-02";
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
  strict: false,
  validateFormats: true,
});
const addFormats = addFormatsModule.default;
addFormats(ajv);
for (const keyword of [
  "x-bounded-map",
  "x-catalog-digest",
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
function sortCanonical<T>(values: readonly T[]): T[] {
  return values
    .map((item) => ({ item, key: canonicalHex(item) }))
    .sort((left, right) => (left.key < right.key ? -1 : left.key > right.key ? 1 : 0))
    .map((entry) => entry.item);
}

function canonicalEqual(left: unknown, right: unknown): boolean {
  return canonicalHex(left) === canonicalHex(right);
}

function domainDigest(domain: string, value: unknown): string {
  const body = canonicalize(value);
  const prefix = utf8ToBytes(domain);
  const input = new Uint8Array(prefix.length + 1 + body.length);
  input.set(prefix);
  input[prefix.length] = 0;
  input.set(body, prefix.length + 1);
  return `sha256:${bytesToHex(sha256(input))}`;
}

function nodeCount(value: unknown): number {
  if (Array.isArray(value)) return 1 + value.reduce<number>((total, item) => total + nodeCount(item), 0);
  if (isRecord(value)) {
    return 1 + Object.values(value).reduce<number>((total, item) => total + nodeCount(item), 0);
  }
  return 1;
}

function expressionNodes(value: unknown): number {
  if (!isRecord(value)) return 0;
  return (Object.hasOwn(value, "op") ? 1 : 0)
    + (Array.isArray(value.args) ? value.args.reduce((total, item) => total + expressionNodes(item), 0) : 0);
}

function operationExpression(value: unknown): unknown {
  if (!isRecord(value)) return null;
  if (typeof value.op === "string") return value;
  if (isRecord(value.value) && typeof value.value.op === "string") return value.value;
  if (isRecord(value.value) && isRecord(value.value.expression)) return value.value.expression;
  if (isRecord(value.value) && isRecord(value.value.value)) return operationExpression(value.value.value);
  return null;
}

function enforceAggregateStructure(raw: Uint8Array, request: RecordValue): void {
  const jsonNodes = nodeCount(request);
  const exprNodes = expressionNodes(operationExpression(request));
  const workUnits = jsonNodes + exprNodes;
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
): PolicyOperationResult {
  const result: RecordValue = {
    accepted: true,
    canonical_hex: bytesToHex(canonical),
    decision: null,
    digest,
    error_code: null,
    matched_rule_ids: [],
    operation,
    proof_kind: null,
    provenance_proof: null,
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

function validatePolicyScope(value: unknown): RecordValue {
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

function normalizeExpression(
  value: unknown,
  resourceAttributes: Readonly<Record<string, PolicyValueType>>,
  scopeMode: boolean,
  allowUnboundResourceAttribute: boolean,
): RecordValue {
  if (!isRecord(value)) throw invalidRequest("PolicyExpr must be an object");
  const op = value.op;
  const args = value.args;
  if (typeof op !== "string" || !Array.isArray(args)) throw invalidRequest("PolicyExpr shape is invalid");
  if (scopeMode && !DATA_SCOPE_OPERATORS.has(op)) throw invalidRequest(`DataScope operator is not whitelisted: ${op}`);
  return {
    op,
    args: args.map((argument) => {
      if (!isRecord(argument)) throw invalidRequest("expression operand must be an object");
      if (typeof argument.op === "string") {
        return normalizeExpression(argument, resourceAttributes, scopeMode, allowUnboundResourceAttribute);
      }
      if (argument.kind === "ATTR") {
        attributeType(
          argument.source,
          argument.name,
          resourceAttributes,
          scopeMode,
          allowUnboundResourceAttribute,
        );
        return structuredClone(argument);
      }
      if (argument.kind === "LITERAL") {
        literalType(argument);
        const literal = structuredClone(argument);
        if (literal.type === "STRING_SET" && Array.isArray(literal.value)) {
          literal.value = sortCanonical(literal.value as string[]);
        }
        return literal;
      }
      throw invalidRequest("expression operand is not one of the closed forms");
    }),
  };
}

function walkExpression(
  expression: RecordValue,
  resourceAttributes: Readonly<Record<string, PolicyValueType>>,
  scopeMode: boolean,
  enforceCanonicalArguments: boolean,
  allowUnboundResourceAttribute: boolean,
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
      const keys = args.map((item) => canonicalHex(item));
      if (keys.some((key, index) => key !== sortCanonical(keys)[index]) || new Set(keys).size !== keys.length) {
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
  const strictInstructions = walkExpression(
    value,
    resourceAttributes,
    scopeMode,
    true,
    allowUnboundResourceAttribute,
  );
  const normalized = normalizeExpression(value, resourceAttributes, scopeMode, allowUnboundResourceAttribute);
  const normalizedInstructions = walkExpression(
    normalized,
    resourceAttributes,
    scopeMode,
    false,
    allowUnboundResourceAttribute,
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

function validateSupportedFeatures(value: readonly string[], label: string): void {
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
  scope.expression = validateExpression(scope.expression, resourceAttributes, true);
  scope.required_features = sortCanonical(requiredFeatures);
  const actual = featureSet(scope.expression as RecordValue);
  const declared = new Set(scope.required_features as string[]);
  if (actual.size !== declared.size || [...actual].some((item) => !declared.has(item))) {
    throw new ContractError(
      "integrity_error",
      "DataScope required_features do not match the actual expression semantics",
    );
  }
  const body = structuredClone(scope);
  delete body.scope_digest;
  const expected = domainDigest(DATA_SCOPE_DOMAIN, body);
  if (scope.scope_digest !== expected) {
    throw new ContractError("integrity_error", "DataScope scope_digest does not match its body");
  }
  return scope;
}

function validateTypeMap(value: unknown): Record<string, PolicyValueType> {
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

function executeValidated(request: RecordValue): PolicyOperationResult {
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
  throw invalidRequest(`operation is not callable in ${CURRENT_STAGE}: ${operation}`);
}

export function executePolicyOperation(rawBytes: Uint8Array): PolicyOperationResult {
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
    const result = executeValidated(parsed);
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
}
