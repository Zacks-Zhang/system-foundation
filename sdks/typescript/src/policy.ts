import { Ajv2020 } from "ajv/dist/2020.js";
import type { ValidateFunction } from "ajv";
import addFormatsModule from "ajv-formats";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils.js";

import {
  generatedCatalog,
  schemasByTitle,
} from "./_generated/index.js";
import { ContractError, invalidRequest } from "./errors.js";
import { canonicalHex, canonicalize } from "./json.js";
import { parseJson } from "./raw.js";

type RecordValue = Record<string, unknown>;

const POLICY_SCHEMA_TITLES = [
  "PolicyExpr",
  "DataScope",
  "PolicyScope",
  "PolicyDependency",
  "RolePermission",
  "RoleDefinition",
  "RoleBinding",
  "PolicyRule",
  "PolicyFragment",
  "PolicyBundle",
  "PolicyHead",
  "PolicySource",
  "PolicyComposition",
  "PolicyRBACInput",
  "PolicyRBACInputs",
  "EffectiveActionDescriptor",
  "AuthorizationScope",
  "ResourceDescriptor",
] as const;
type PolicySchemaTitle = typeof POLICY_SCHEMA_TITLES[number];

const SCOPE_RANK = Object.freeze({ GLOBAL: 0, TENANT: 1, CALLER: 2 } as const);
const CATEGORY_RANK = Object.freeze({
  PUBLIC_NONSECURITY: 0,
  LOCAL_READ: 1,
  LOCAL_WRITE: 2,
  FRESH_SENSITIVE: 3,
  CRITICAL_APPROVAL: 4,
} as const);
const EFFECTS = new Set(["ALLOW", "DENY", "APPROVAL_REQUIRED"]);
const POLICY_OPERATORS = new Set([
  "AND", "OR", "NOT", "EQ", "NE", "IN", "NOT_IN", "LT", "LE", "GT", "GE",
  "STARTS_WITH", "ENDS_WITH", "CONTAINS", "EXISTS", "TIME_BEFORE", "TIME_AFTER",
]);
const DATA_SCOPE_OPERATORS = new Set(
  [...POLICY_OPERATORS].filter((operator) => !["EXISTS", "TIME_BEFORE", "TIME_AFTER"].includes(operator)),
);
const DATA_SCOPE_SOURCES = new Set(["TENANT", "CALLER", "RESOURCE_ATTRIBUTE", "RESOURCE_INSTANCE", "REQUEST"]);
const DATA_SCOPE_OPERATIONS = new Set(["list", "count", "aggregate", "sort", "export", "get"]);
const POLICY_SOURCES: Readonly<Record<string, Readonly<Record<string, PolicyValueType>>>> = {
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
export type PolicyValueType = "STRING" | "NUMBER" | "BOOLEAN" | "TIME" | "STRING_SET";
const POLICY_VALUE_TYPES = new Set<PolicyValueType>(["STRING", "NUMBER", "BOOLEAN", "TIME", "STRING_SET"]);
const LOWERCASE_FEATURE = /^[a-z][a-z0-9._-]{0,127}$/;
const RESOURCE_ATTRIBUTE_NAME = /^[a-z][a-z0-9_]{0,63}$/;
const TIME_VALUE = /^(?!0000)[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const REVISION = /^(?:0|[1-9][0-9]*)$/;
const RESOURCE_TYPE_URN = /^(?!.*[\r\n])urn:omni:resource:(?:[a-z][a-z0-9-]{0,62}(?:\.[a-z][a-z0-9-]{0,62})*|tenant-[a-z][a-z0-9-]{0,55}:[a-z][a-z0-9-]{0,62}(?:\.[a-z][a-z0-9-]{0,62})*):[a-z][a-z0-9-]{0,62}(?:\/[a-z][a-z0-9-]{0,62}){0,7}$/;
const REVOCATION_CURSOR = /^rev:(?:global|tenant:[a-z][a-z0-9-]{0,55}|caller:[a-z][a-z0-9-]{0,55}:[a-z][a-z0-9_-]{0,127}):(0|[1-9][0-9]*)$/;
const MAX_REVISION = 18446744073709551615n;
const encoder = new TextEncoder();

const generatedSchemas = schemasByTitle as unknown as Readonly<Record<string, unknown>>;
const generatedValues = generatedCatalog as unknown as Readonly<Record<string, unknown>>;
const ajv = new Ajv2020({
  allErrors: true,
  ownProperties: true,
  strict: true,
  strictRequired: false,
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
const validators = new Map<PolicySchemaTitle, ValidateFunction>();

export interface PolicyMaterial<T extends object = RecordValue> {
  readonly value: T;
  readonly canonical: Uint8Array;
  readonly digest: string;
}

export interface PolicyDecision {
  readonly decision: "ALLOW" | "DENY" | "APPROVAL_REQUIRED";
  readonly output: RecordValue;
  readonly canonical: Uint8Array;
  readonly digest: string;
  readonly matchedRuleIds: readonly string[];
  readonly error: string | null;
}

export type DataScopeOperation = "list" | "count" | "aggregate" | "sort" | "export" | "get";

export interface DataScopePlan {
  readonly schema: "omni.foundation.data-scope-plan.v1";
  readonly scope_digest: string;
  readonly resource_type: string;
  readonly policy_revision: string;
  readonly predicate: RecordValue;
  readonly operations: readonly DataScopeOperation[];
}

export interface DataScopeCompileOptions {
  readonly fieldMapping: {
    readonly digest: string;
    readonly fields: Readonly<Record<string, PolicyValueType>>;
  };
  readonly resourceAttributeTypes: Readonly<Record<string, PolicyValueType>>;
  readonly availableFeatures: Iterable<string>;
  readonly expectedResourceType: string;
  readonly expectedPolicyRevision: string;
}

export interface CompilePolicyFragmentOptions {
  readonly scope: unknown;
  readonly policyRevision: string;
  readonly roleDefinitions: readonly unknown[];
  readonly roleBindings: readonly unknown[];
  readonly effectiveActions?: readonly unknown[] | undefined;
  readonly effectiveNow: string;
  readonly resourceAttributeTypes?: Readonly<Record<string, PolicyValueType>> | undefined;
}

export interface ValidatePolicyBundleOptions {
  readonly fragments?: readonly unknown[] | undefined;
  readonly rbacInputs?: readonly unknown[] | undefined;
  readonly manifestActions?: Readonly<Record<string, string>> | undefined;
  readonly resourceAttributeTypes?: Readonly<Record<string, PolicyValueType>> | undefined;
}

export interface EvaluatePolicyBundleOptions {
  readonly environment: Readonly<Record<string, unknown>>;
  readonly effectiveNow: string;
  readonly resourceAttributeTypes?: Readonly<Record<string, PolicyValueType>> | undefined;
  readonly maxInstructions?: number | undefined;
  readonly maxDurationMs?: number | undefined;
}

export interface ValidatePolicyHeadOptions {
  readonly bundle?: unknown;
  readonly checkpoint?: Readonly<Record<string, unknown>> | undefined;
  readonly previous?: unknown;
}

export interface DelegationConstraintOptions {
  readonly parentResourceConstraints?: unknown;
  readonly parentDataScope?: unknown;
  readonly resourceAttributeTypes?: Readonly<Record<string, PolicyValueType>> | undefined;
}

export interface AuthorizationDataScopeValidation {
  readonly effectiveAction: unknown;
  readonly resourceDescriptor: unknown;
  readonly declaredFields: readonly string[];
  readonly expectedResourceInstanceDigest?: string | null;
  readonly policyRevision?: string | undefined;
}

export interface PolicyOperationResult {
  readonly accepted: boolean;
  readonly error_code: string | null;
  readonly canonical_hex: string | null;
  readonly digest: string | null;
}

const POLICY_OPERATION_FIELDS: Readonly<Record<string, {
  readonly required: readonly string[];
  readonly allowed: readonly string[];
}>> = {
  policy_scope_validate: {
    required: ["scope_type", "tenant_id", "caller_id", "scope_key"],
    allowed: ["scope_type", "tenant_id", "caller_id", "scope_key"],
  },
  policy_expr_validate: { required: ["op", "args"], allowed: ["op", "args"] },
  hook_expression_validate: {
    required: [],
    allowed: ["operator", "op", "args"],
  },
  data_scope_digest: {
    required: ["scope_id", "resource_type", "expression", "required_features", "attribute_schema_digest", "policy_revision", "scope_digest"],
    allowed: ["scope_id", "resource_type", "expression", "required_features", "attribute_schema_digest", "policy_revision", "scope_digest"],
  },
  data_scope_compile: {
    required: ["value", "field_mapping", "resource_attribute_types", "available_features", "expected_resource_type", "expected_policy_revision", "operations"],
    allowed: ["value", "field_mapping", "resource_attribute_types", "available_features", "expected_resource_type", "expected_policy_revision", "operations"],
  },
  delegation_constraints_validate: {
    required: ["resource_constraints", "data_scope", "data_scope_digest"],
    allowed: ["resource_constraints", "data_scope", "data_scope_digest", "parent_resource_constraints", "parent_data_scope", "resource_attribute_types"],
  },
  policy_source_digest: {
    required: ["scope", "source_kind"],
    allowed: ["scope", "source_kind", "role_definition", "role_binding", "permission", "direct_rule", "resource_attribute_types"],
  },
  policy_composition_digest: {
    required: ["scope", "rbac_compiler_owner", "rbac_compiler_version", "rbac_compiler_revision", "policy_dependencies"],
    allowed: ["scope", "rbac_compiler_owner", "rbac_compiler_version", "rbac_compiler_revision", "policy_dependencies"],
  },
  policy_fragment_digest: {
    required: ["scope", "policy_revision", "rules", "effective_actions"],
    allowed: ["scope", "policy_revision", "rules", "effective_actions"],
  },
  policy_rbac_inputs_digest: {
    required: ["inputs"],
    allowed: ["inputs", "resource_attribute_types"],
  },
  policy_rbac_compile: {
    required: ["scope", "policy_revision", "role_definitions", "role_bindings", "effective_now"],
    allowed: ["scope", "policy_revision", "role_definitions", "role_bindings", "effective_actions", "effective_now", "resource_attribute_types"],
  },
  policy_bundle_compile: {
    required: ["schema", "contract_version", "bundle_id", "scope", "policy_revision", "created_at", "not_before", "valid_until", "max_stale_ms", "rbac_compiler_owner", "rbac_compiler_version", "rbac_compiler_revision", "fragments", "policy_dependencies", "rbac_inputs", "input_windows", "manifest_actions", "resource_attribute_types", "resource_attribute_type_map", "content_signatures"],
    allowed: ["schema", "contract_version", "bundle_id", "scope", "policy_revision", "created_at", "not_before", "valid_until", "max_stale_ms", "rbac_compiler_owner", "rbac_compiler_version", "rbac_compiler_revision", "fragments", "policy_dependencies", "rbac_inputs", "input_windows", "manifest_actions", "resource_attribute_types", "resource_attribute_type_map", "content_signatures"],
  },
  policy_bundle_validate: {
    required: ["value"],
    allowed: ["value", "fragments", "rbac_inputs", "manifest_actions", "resource_attribute_types"],
  },
  policy_decision: {
    required: ["value", "environment", "effective_now"],
    allowed: ["value", "environment", "effective_now", "resource_attribute_types", "max_instructions", "max_duration_ms"],
  },
  policy_head_validate: {
    required: ["value"],
    allowed: ["value", "bundle", "checkpoint", "previous"],
  },
  authorization_data_scope_validate: {
    required: ["value", "effective_action", "resource_descriptor", "declared_fields"],
    allowed: ["value", "effective_action", "resource_descriptor", "declared_fields", "expected_resource_instance_digest", "policy_revision"],
  },
};

function isRecord(value: unknown): value is RecordValue {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseInput(value: unknown): unknown {
  return value instanceof Uint8Array ? parseJson(value) : structuredClone(value);
}

function recordValue(value: unknown, label: string): RecordValue {
  const parsed = parseInput(value);
  if (!isRecord(parsed)) throw invalidRequest(label + " must be an object");
  return parsed;
}

function policySchema(title: PolicySchemaTitle): RecordValue {
  const schema = generatedSchemas[title];
  if (!isRecord(schema)) {
    throw invalidRequest("generated policy schema is missing: " + title);
  }
  return schema;
}

function schemaValidator(title: PolicySchemaTitle): ValidateFunction {
  const existing = validators.get(title);
  if (existing !== undefined) return existing;
  const validator = ajv.compile(policySchema(title));
  validators.set(title, validator);
  return validator;
}

function schemaError(title: PolicySchemaTitle, validator: ValidateFunction): ContractError {
  const first = validator.errors?.[0];
  const location = first?.instancePath || "<root>";
  return invalidRequest(title + " validation failed at " + location + ": " + (first?.message ?? "invalid value"));
}

function validateSchema(value: unknown, title: PolicySchemaTitle): RecordValue {
  const parsed = parseInput(value);
  if (!isRecord(parsed)) throw invalidRequest(title + " must be an object");
  const validator = schemaValidator(title);
  if (!validator(parsed)) throw schemaError(title, validator);
  return parsed;
}

function catalogDomain(name: string): string {
  const value = generatedValues[name];
  if (typeof value !== "string" || value.length === 0) {
    throw invalidRequest("catalog is missing digest domain " + name);
  }
  return value;
}

function domainDigest(domain: string, value: unknown): string {
  const canonical = canonicalize(value);
  const domainBytes = utf8ToBytes(domain);
  const input = new Uint8Array(domainBytes.length + 1 + canonical.length);
  input.set(domainBytes, 0);
  input[domainBytes.length] = 0;
  input.set(canonical, domainBytes.length + 1);
  return "sha256:" + bytesToHex(sha256(input));
}

function canonicalCompare(left: unknown, right: unknown): number {
  const leftBytes = canonicalize(left);
  const rightBytes = canonicalize(right);
  const common = Math.min(leftBytes.length, rightBytes.length);
  for (let index = 0; index < common; index += 1) {
    const difference = leftBytes[index]! - rightBytes[index]!;
    if (difference !== 0) return difference < 0 ? -1 : 1;
  }
  return leftBytes.length - rightBytes.length;
}

function sortCanonical<T>(values: readonly T[]): T[] {
  return [...values].sort(canonicalCompare);
}

function hasExactKeys(value: RecordValue, fields: readonly string[]): boolean {
  return canonicalEqual(sortCanonical(Object.keys(value)), sortCanonical(fields));
}

function orderedUnique(values: readonly unknown[]): RecordValue[] {
  const unique = new Map<string, RecordValue>();
  for (const value of values) {
    if (!isRecord(value)) throw invalidRequest("PolicyExpr argument must be an object");
    unique.set(canonicalHex(value), value);
  }
  return [...unique.entries()]
    .sort(([left], [right]) => canonicalCompare(left, right))
    .map(([, value]) => value);
}

function rejectDuplicateIdentities(
  values: readonly RecordValue[],
  fields: readonly string[],
  label: string,
): void {
  const canonical = values.map(canonicalHex);
  if (new Set(canonical).size !== canonical.length) {
    throw invalidRequest(label + " contains a duplicate element");
  }
  const identities = values.map((value) => fields.map((field) => canonicalHex(value[field])).join("\u0000"));
  if (new Set(identities).size !== identities.length) {
    throw invalidRequest(label + " contains conflicting entries with the same identity");
  }
}

function canonicalEqual(left: unknown, right: unknown): boolean {
  return canonicalHex(left) === canonicalHex(right);
}

function byteLength(value: string): number {
  return encoder.encode(value).length;
}

function assertDigest(value: unknown, label: string): asserts value is string {
  if (typeof value !== "string" || !DIGEST.test(value)) {
    throw invalidRequest(label + " is not a canonical SHA-256 digest");
  }
}

function assertRevision(value: unknown, label: string): asserts value is string {
  if (typeof value !== "string" || !REVISION.test(value) || BigInt(value) > MAX_REVISION) {
    throw invalidRequest(label + " is not a canonical uint64 string");
  }
}

function assertTime(value: unknown, label: string): string {
  if (typeof value !== "string" || !TIME_VALUE.test(value)) {
    throw invalidRequest(label + " must be exact UTC RFC 3339 with milliseconds");
  }
  const milliseconds = Date.parse(value);
  if (!Number.isFinite(milliseconds) || new Date(milliseconds).toISOString() !== value) {
    throw invalidRequest(label + " must be a valid exact UTC RFC 3339 timestamp with milliseconds");
  }
  return value;
}

function timeMs(value: unknown, label: string): number {
  return Date.parse(assertTime(value, label));
}

function assertFeatureSyntax(value: unknown): string {
  if (typeof value !== "string" || !LOWERCASE_FEATURE.test(value)) {
    throw invalidRequest("required_features must contain lowercase canonical feature names");
  }
  return value;
}

function assertFeature(value: unknown): string {
  const feature = assertFeatureSyntax(value);
  if (!supportedPolicyFeatures().has(feature)) {
    throw invalidRequest("required_features contains a feature outside the generated catalog: " + feature);
  }
  return feature;
}

function stringArray(value: unknown, label: string): string[] {
  if (!Array.isArray(value) || value.some((item) => typeof item !== "string")) {
    throw invalidRequest(label + " must be a string array");
  }
  return value as string[];
}

function scopeRecord(value: unknown): RecordValue {
  return validateSchema(value, "PolicyScope");
}

export function validatePolicyScope(value: unknown): RecordValue {
  const scope = scopeRecord(value);
  const kind = scope.scope_type;
  const tenant = scope.tenant_id;
  const caller = scope.caller_id;
  if (kind === "GLOBAL") {
    if (tenant !== null || caller !== null || scope.scope_key !== "global") {
      throw invalidRequest("GLOBAL PolicyScope has non-null tenant/caller or a noncanonical scope_key");
    }
  } else if (kind === "TENANT") {
    if (typeof tenant !== "string" || caller !== null || scope.scope_key !== "tenant:" + tenant) {
      throw invalidRequest("TENANT PolicyScope fields or scope_key are inconsistent");
    }
  } else if (kind === "CALLER") {
    if (
      typeof tenant !== "string"
      || typeof caller !== "string"
      || scope.scope_key !== "caller:" + tenant + ":" + caller
    ) {
      throw invalidRequest("CALLER PolicyScope fields or scope_key are inconsistent");
    }
  } else {
    throw invalidRequest("PolicyScope type is not supported");
  }
  return scope;
}

export function policyScopeRank(scope: unknown): number {
  const kind = validatePolicyScope(scope).scope_type;
  if (kind !== "GLOBAL" && kind !== "TENANT" && kind !== "CALLER") {
    throw invalidRequest("PolicyScope type is not supported");
  }
  return SCOPE_RANK[kind];
}

function scopeMember(source: RecordValue, target: RecordValue): boolean {
  if (source.scope_type === "GLOBAL") return true;
  if (source.scope_type === "TENANT") {
    return (target.scope_type === "TENANT" || target.scope_type === "CALLER")
      && source.tenant_id === target.tenant_id;
  }
  return target.scope_type === "CALLER"
    && source.tenant_id === target.tenant_id
    && source.caller_id === target.caller_id;
}

function expectedDependencies(scope: RecordValue): readonly string[] {
  if (scope.scope_type === "GLOBAL") return ["GLOBAL"];
  if (scope.scope_type === "TENANT") return ["GLOBAL", "TENANT"];
  return ["GLOBAL", "TENANT", "CALLER"];
}

function attributeType(
  source: unknown,
  name: unknown,
  resourceAttributeTypes: Readonly<Record<string, PolicyValueType>> | undefined,
  scopeMode: boolean,
): PolicyValueType {
  if (typeof source !== "string" || typeof name !== "string") {
    throw invalidRequest("attribute source and name must be strings");
  }
  if (source === "RESOURCE_ATTRIBUTE") {
    const declared = resourceAttributeTypes?.[name];
    if (declared === undefined || !POLICY_VALUE_TYPES.has(declared)) {
      throw invalidRequest("RESOURCE_ATTRIBUTE is not declared: " + name);
    }
    return declared;
  }
  const declared = POLICY_SOURCES[source]?.[name];
  if (declared === undefined) {
    throw invalidRequest("attribute source/name is not whitelisted: " + source + "." + name);
  }
  if (scopeMode) {
    if (!DATA_SCOPE_SOURCES.has(source)) throw invalidRequest("DataScope source is not whitelisted: " + source);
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
  const kind = value.type;
  if (typeof kind !== "string" || !POLICY_VALUE_TYPES.has(kind as PolicyValueType)) {
    throw invalidRequest("literal type is not whitelisted");
  }
  const literal = value.value;
  if (kind === "STRING") {
    if (typeof literal !== "string" || byteLength(literal) > 2048) {
      throw invalidRequest("STRING literal is missing or exceeds 2048 UTF-8 bytes");
    }
  } else if (kind === "NUMBER") {
    if (typeof literal !== "number" || !Number.isFinite(literal)) {
      throw invalidRequest("NUMBER literal must be a finite JSON number");
    }
  } else if (kind === "BOOLEAN") {
    if (typeof literal !== "boolean") throw invalidRequest("BOOLEAN literal must be a JSON boolean");
  } else if (kind === "TIME") {
    assertTime(literal, "TIME literal");
  } else {
    if (!Array.isArray(literal) || literal.length === 0
      || literal.some((item) => typeof item !== "string" || byteLength(item) > 2048)
      || new Set(literal).size !== literal.length) {
      throw invalidRequest("STRING_SET literal must be a non-empty unique string array");
    }
  }
  return kind as PolicyValueType;
}

function expressionType(
  expression: RecordValue,
  resourceAttributeTypes: Readonly<Record<string, PolicyValueType>> | undefined,
  scopeMode: boolean,
): PolicyValueType {
  const op = expression.op;
  const operands = expression.args;
  if (typeof op !== "string" || !Array.isArray(operands)) {
    throw invalidRequest("PolicyExpr operator and args are invalid");
  }
  const operandTypes = operands.map((operand) => {
    if (!isRecord(operand)) throw invalidRequest("Operand must be an object");
    if (Object.hasOwn(operand, "op")) return expressionType(operand, resourceAttributeTypes, scopeMode);
    if (operand.kind === "ATTR") return attributeType(operand.source, operand.name, resourceAttributeTypes, scopeMode);
    if (operand.kind === "LITERAL") return literalType(operand);
    throw invalidRequest("Operand is not one of the closed forms");
  });
  if (op === "AND" || op === "OR") {
    if (operandTypes.some((type) => type !== "BOOLEAN")) throw invalidRequest(op + " operands must evaluate to BOOLEAN");
    return "BOOLEAN";
  }
  if (op === "NOT") {
    if (operandTypes.length !== 1 || operandTypes[0] !== "BOOLEAN") throw invalidRequest("NOT requires one BOOLEAN");
    return "BOOLEAN";
  }
  if (op === "EXISTS") {
    if (operands.length !== 1 || !isRecord(operands[0]) || operands[0].kind !== "ATTR") {
      throw invalidRequest("EXISTS requires exactly one ATTR operand");
    }
    return "BOOLEAN";
  }
  if (op === "EQ" || op === "NE") {
    if (operandTypes.length !== 2 || operandTypes[0] !== operandTypes[1]) {
      throw invalidRequest(op + " requires two operands of the same type");
    }
    return "BOOLEAN";
  }
  if (op === "IN" || op === "NOT_IN") {
    if (operandTypes.length !== 2 || operandTypes[0] !== "STRING" || operandTypes[1] !== "STRING_SET") {
      throw invalidRequest(op + " requires STRING and STRING_SET");
    }
    return "BOOLEAN";
  }
  if (["LT", "LE", "GT", "GE", "TIME_BEFORE", "TIME_AFTER"].includes(op)) {
    const allowed = op.startsWith("TIME_") ? ["TIME"] : ["NUMBER", "TIME"];
    if (operandTypes.length !== 2 || operandTypes[0] !== operandTypes[1]
      || !allowed.includes(operandTypes[0] ?? "")) {
      throw invalidRequest(op + " operands have incompatible types");
    }
    return "BOOLEAN";
  }
  if (op === "STARTS_WITH" || op === "ENDS_WITH") {
    if (operandTypes.length !== 2 || operandTypes.some((type) => type !== "STRING")) {
      throw invalidRequest(op + " requires two STRING operands");
    }
    return "BOOLEAN";
  }
  if (op === "CONTAINS") {
    if (!(
      (operandTypes[0] === "STRING" && operandTypes[1] === "STRING")
      || (operandTypes[0] === "STRING_SET" && operandTypes[1] === "STRING")
    )) {
      throw invalidRequest("CONTAINS operand types are incompatible");
    }
    return "BOOLEAN";
  }
  throw invalidRequest("Policy operator is not whitelisted: " + op);
}

function normalizeExpression(
  value: unknown,
  resourceAttributeTypes: Readonly<Record<string, PolicyValueType>> | undefined,
  scopeMode: boolean,
): RecordValue {
  const parsed = validateSchema(value, "PolicyExpr");
  const op = parsed.op;
  const rawArgs = parsed.args;
  if (typeof op !== "string" || !Array.isArray(rawArgs)) throw invalidRequest("PolicyExpr operator and args are invalid");
  if (scopeMode && !DATA_SCOPE_OPERATORS.has(op)) throw invalidRequest("DataScope operator is not whitelisted: " + op);
  if (!scopeMode && !POLICY_OPERATORS.has(op)) throw invalidRequest("Policy operator is not whitelisted: " + op);
  let args = rawArgs.map((raw) => {
    if (!isRecord(raw)) throw invalidRequest("Operand must be an object");
    if (Object.hasOwn(raw, "op")) return normalizeExpression(raw, resourceAttributeTypes, scopeMode);
    if (raw.kind === "ATTR") {
      attributeType(raw.source, raw.name, resourceAttributeTypes, scopeMode);
      return structuredClone(raw);
    }
    if (raw.kind === "LITERAL") {
      literalType(raw);
      const normalized = structuredClone(raw);
      if (normalized.type === "STRING_SET" && Array.isArray(normalized.value)) {
        normalized.value = sortCanonical(normalized.value as string[]);
      }
      return normalized;
    }
    throw invalidRequest("Operand is not one of the closed forms");
  });
  if (op === "AND" || op === "OR") args = orderedUnique(args);
  return { op, args };
}

function walkExpression(
  expression: RecordValue,
  resourceAttributeTypes: Readonly<Record<string, PolicyValueType>> | undefined,
  scopeMode: boolean,
  enforceCanonical: boolean,
): number {
  const nodeBudget = scopeMode ? 128 : 256;
  const depthBudget = scopeMode ? 8 : 16;
  const fanoutBudget = scopeMode ? 32 : 64;
  const attributeBudget = scopeMode ? 32 : 64;
  const serializedBudget = scopeMode ? 32768 : 65536;
  let nodes = 0;
  let attributeRefs = 0;
  let maxDepth = 0;

  const visit = (value: RecordValue, depth: number): PolicyValueType => {
    nodes += 1;
    maxDepth = Math.max(maxDepth, depth);
    if (depth > depthBudget) throw invalidRequest("PolicyExpr exceeds the nesting-depth budget");
    const op = value.op;
    const args = value.args;
    if (typeof op !== "string" || !Array.isArray(args)) throw invalidRequest("PolicyExpr operator and args are invalid");
    const minimum = op === "NOT" || op === "EXISTS" ? 1 : 2;
    const maximum = op === "AND" || op === "OR" ? fanoutBudget : 2;
    if (args.length < minimum || args.length > maximum) throw invalidRequest(op + " has an invalid argument count");
    if ((op === "AND" || op === "OR") && enforceCanonical) {
      const keys = args.map((child) => canonicalHex(normalizeExpression(child, resourceAttributeTypes, scopeMode)));
      const sorted = sortCanonical(keys);
      if (keys.some((key, index) => key !== sorted[index]) || new Set(keys).size !== keys.length) {
        throw invalidRequest(op + " arguments must be sorted and unique");
      }
    }
    for (const child of args) {
      if (!isRecord(child)) throw invalidRequest("Operand must be an object");
      if (Object.hasOwn(child, "op")) visit(child, depth + 1);
      else if (child.kind === "ATTR") {
        nodes += 1;
        attributeRefs += 1;
        attributeType(child.source, child.name, resourceAttributeTypes, scopeMode);
      } else if (child.kind === "LITERAL") {
        nodes += 1;
        literalType(child);
      } else {
        throw invalidRequest("Operand is not one of the closed forms");
      }
    }
    return expressionType(value, resourceAttributeTypes, scopeMode);
  };

  if (visit(expression, 1) !== "BOOLEAN") throw invalidRequest("top-level PolicyExpr must evaluate to BOOLEAN");
  if (nodes > nodeBudget) throw invalidRequest("PolicyExpr exceeds the node budget");
  if (maxDepth > depthBudget) throw invalidRequest("PolicyExpr exceeds the nesting-depth budget");
  if (attributeRefs > attributeBudget) throw invalidRequest("PolicyExpr exceeds the attribute-reference budget");
  if (canonicalize(expression).length > serializedBudget) throw invalidRequest("PolicyExpr exceeds the serialized-size budget");
  return nodes;
}

export function normalizePolicyExpr(
  value: unknown,
  resourceAttributeTypes?: Readonly<Record<string, PolicyValueType>>,
): RecordValue {
  const normalized = normalizeExpression(value, resourceAttributeTypes, false);
  walkExpression(normalized, resourceAttributeTypes, false, true);
  return normalized;
}

export function validatePolicyExpr(
  value: unknown,
  options: {
    readonly resourceAttributeTypes?: Readonly<Record<string, PolicyValueType>> | undefined;
    readonly enforceCanonical?: boolean | undefined;
  } = {},
): RecordValue {
  const strict = validateSchema(value, "PolicyExpr");
  if (options.enforceCanonical !== false) {
    walkExpression(strict, options.resourceAttributeTypes, false, true);
  }
  const normalized = normalizeExpression(strict, options.resourceAttributeTypes, false);
  walkExpression(normalized, options.resourceAttributeTypes, false, options.enforceCanonical !== false);
  return normalized;
}

export function policyExprDigest(value: unknown): string {
  return domainDigest(catalogDomain("policy_expr_digest_domain"), validatePolicyExpr(value));
}

export function validateHookExpression(
  value: unknown,
  resourceAttributeTypes?: Readonly<Record<string, PolicyValueType>>,
): RecordValue {
  if (isRecord(value) && Object.keys(value).length === 1 && value.operator === "TRUE") {
    return structuredClone(value);
  }
  return validatePolicyExpr(value, { resourceAttributeTypes });
}

function attributeValue(environment: Readonly<Record<string, unknown>>, operand: RecordValue): unknown {
  if (typeof operand.source !== "string" || typeof operand.name !== "string") {
    throw invalidRequest("attribute source and name must be strings");
  }
  const section = environment[operand.source.toLowerCase()];
  if (!isRecord(section) || !Object.hasOwn(section, operand.name) || section[operand.name] === null) {
    throw invalidRequest("attribute value is missing: " + operand.source + "." + operand.name);
  }
  return structuredClone(section[operand.name]);
}

function literalValue(operand: RecordValue): unknown {
  const kind = literalType(operand);
  const value = structuredClone(operand.value);
  return kind === "STRING_SET" && Array.isArray(value) ? sortCanonical(value as string[]) : value;
}

function validateValueType(value: unknown, declared: PolicyValueType): void {
  if (declared === "STRING") {
    if (typeof value !== "string") throw invalidRequest("attribute value does not match declared STRING");
  } else if (declared === "NUMBER") {
    if (typeof value !== "number" || !Number.isFinite(value)) throw invalidRequest("attribute value does not match declared NUMBER");
  } else if (declared === "BOOLEAN") {
    if (typeof value !== "boolean") throw invalidRequest("attribute value does not match declared BOOLEAN");
  } else if (declared === "TIME") {
    assertTime(value, "attribute TIME value");
  } else {
    if (!Array.isArray(value) || value.length === 0 || value.some((item) => typeof item !== "string")
      || new Set(value).size !== value.length) {
      throw invalidRequest("attribute value does not match declared STRING_SET");
    }
  }
}

export function evaluatePolicyExpr(
  value: unknown,
  environment: Readonly<Record<string, unknown>>,
  options: {
    readonly resourceAttributeTypes?: Readonly<Record<string, PolicyValueType>> | undefined;
    readonly maxInstructions?: number | undefined;
    readonly maxDurationMs?: number | undefined;
  } = {},
): boolean {
  const expression = validatePolicyExpr(value, {
    resourceAttributeTypes: options.resourceAttributeTypes,
    enforceCanonical: true,
  });
  if (!isRecord(environment)) throw invalidRequest("PolicyExpr environment must be an object");
  const maxInstructions = options.maxInstructions ?? 4096;
  const maxDurationMs = options.maxDurationMs ?? 10;
  if (!Number.isInteger(maxInstructions) || maxInstructions < 1 || maxInstructions > 4096
    || typeof maxDurationMs !== "number" || !Number.isFinite(maxDurationMs)
    || maxDurationMs <= 0 || maxDurationMs > 10) {
    throw invalidRequest("PolicyExpr runtime budgets are invalid or exceed the Contract maximum");
  }
  const started = performance.now();
  let instructions = 0;
  const tick = (): void => {
    instructions += 1;
    if (instructions > maxInstructions) throw invalidRequest("PolicyExpr exceeded the runtime instruction budget");
    if (performance.now() - started > maxDurationMs) throw invalidRequest("PolicyExpr exceeded the runtime time budget");
  };
  type EvalOperand = readonly [unknown, PolicyValueType];
  const evalOperand = (operand: RecordValue): EvalOperand => {
    tick();
    if (Object.hasOwn(operand, "op")) return [evalExpr(operand), "BOOLEAN"];
    if (operand.kind === "ATTR") {
      const declared = attributeType(operand.source, operand.name, options.resourceAttributeTypes, false);
      const raw = attributeValue(environment, operand);
      validateValueType(raw, declared);
      return [declared === "STRING_SET" && Array.isArray(raw) ? sortCanonical(raw as string[]) : raw, declared];
    }
    return [literalValue(operand), operand.type as PolicyValueType];
  };
  const evalExpr = (expr: RecordValue): boolean => {
    tick();
    const op = expr.op;
    const args = expr.args;
    if (typeof op !== "string" || !Array.isArray(args)) throw invalidRequest("PolicyExpr operator and args are invalid");
    if (op === "AND" || op === "OR") {
      let result = op === "AND";
      for (const raw of args) {
        if (!isRecord(raw)) throw invalidRequest("Operand must be an object");
        const [value, type] = evalOperand(raw);
        if (type !== "BOOLEAN") throw invalidRequest(op + " operand is not BOOLEAN");
        validateValueType(value, "BOOLEAN");
        result = op === "AND" ? result && Boolean(value) : result || Boolean(value);
      }
      return result;
    }
    if (op === "NOT") {
      const operand = args[0];
      if (!isRecord(operand)) throw invalidRequest("Operand must be an object");
      const [value, type] = evalOperand(operand);
      if (type !== "BOOLEAN") throw invalidRequest("NOT operand is not BOOLEAN");
      return !Boolean(value);
    }
    if (op === "EXISTS") {
      const operand = args[0];
      if (!isRecord(operand)) throw invalidRequest("Operand must be an object");
      try {
        attributeValue(environment, operand);
        return true;
      } catch (error) {
        if (error instanceof ContractError) return false;
        throw error;
      }
    }
    const leftOperand = args[0];
    const rightOperand = args[1];
    if (!isRecord(leftOperand) || !isRecord(rightOperand)) throw invalidRequest("Operand must be an object");
    let [left, leftType] = evalOperand(leftOperand);
    const [right, rightType] = evalOperand(rightOperand);
    if (leftType !== rightType && op !== "IN" && op !== "NOT_IN") {
      throw invalidRequest("comparison operand types differ");
    }
    if (op === "EQ") return canonicalEqual(left, right);
    if (op === "NE") return !canonicalEqual(left, right);
    if (op === "IN" || op === "NOT_IN") {
      if (leftType !== "STRING" || rightType !== "STRING_SET" || !Array.isArray(right)) {
        throw invalidRequest(op + " operand types are invalid");
      }
      const present = right.includes(left);
      return op === "IN" ? present : !present;
    }
    if (["LT", "LE", "GT", "GE"].includes(op)) {
      let comparableLeft: number;
      let comparableRight: number;
      if (leftType === "TIME") {
        comparableLeft = timeMs(left, "left TIME");
        comparableRight = timeMs(right, "right TIME");
      } else if (leftType === "NUMBER" && typeof left === "number" && typeof right === "number") {
        comparableLeft = left;
        comparableRight = right;
      } else {
        throw invalidRequest(op + " requires NUMBER or TIME");
      }
      if (op === "LT") return comparableLeft < comparableRight;
      if (op === "LE") return comparableLeft <= comparableRight;
      if (op === "GT") return comparableLeft > comparableRight;
      return comparableLeft >= comparableRight;
    }
    if (op === "TIME_BEFORE" || op === "TIME_AFTER") {
      if (leftType !== "TIME" || rightType !== "TIME") throw invalidRequest(op + " requires TIME operands");
      return op === "TIME_BEFORE"
        ? timeMs(left, "left TIME") < timeMs(right, "right TIME")
        : timeMs(left, "left TIME") > timeMs(right, "right TIME");
    }
    if (op === "STARTS_WITH" || op === "ENDS_WITH") {
      if (typeof left !== "string" || typeof right !== "string") throw invalidRequest(op + " requires STRING operands");
      return op === "STARTS_WITH" ? left.startsWith(right) : left.endsWith(right);
    }
    if (op === "CONTAINS") {
      if (typeof left === "string" && typeof right === "string") return left.includes(right);
      if (Array.isArray(left) && typeof right === "string") return left.includes(right);
      throw invalidRequest("CONTAINS operand types are invalid");
    }
    throw invalidRequest("Policy operator is not whitelisted: " + op);
  };
  return evalExpr(expression);
}

function dataScopeBody(value: RecordValue): RecordValue {
  const body = structuredClone(value);
  delete body.scope_digest;
  return body;
}

function normalizeDataScope(
  value: unknown,
  resourceAttributeTypes: Readonly<Record<string, PolicyValueType>> | undefined,
): RecordValue {
  const scope = validateSchema(value, "DataScope");
  const strict = structuredClone(scope.expression);
  if (!isRecord(strict)) throw invalidRequest("DataScope expression must be an object");
  walkExpression(strict, resourceAttributeTypes, true, true);
  const expression = normalizeExpression(scope.expression, resourceAttributeTypes, true);
  walkExpression(expression, resourceAttributeTypes, true, true);
  scope.expression = expression;
  scope.required_features = sortCanonical(stringArray(scope.required_features, "required_features"));
  for (const feature of scope.required_features as readonly string[]) assertFeature(feature);
  const derivedFeatures = sortCanonical([...derivedDataScopeFeatures(expression)]);
  if (!canonicalEqual(scope.required_features, derivedFeatures)) {
    throw new ContractError(
      "integrity_error",
      "DataScope required_features do not match its actual expression semantics",
    );
  }
  const expected = domainDigest(catalogDomain("data_scope_digest_domain"), dataScopeBody(scope));
  if (scope.scope_digest !== expected) {
    throw new ContractError("integrity_error", "DataScope scope_digest does not match its body");
  }
  return scope;
}

export function validateDataScope(
  value: unknown,
  options: {
    readonly resourceAttributeTypes?: Readonly<Record<string, PolicyValueType>> | undefined;
    readonly enforceCanonical?: boolean | undefined;
  } = {},
): RecordValue {
  const scope = normalizeDataScope(value, options.resourceAttributeTypes);
  return scope;
}

export function dataScopeDigest(
  value: unknown,
  resourceAttributeTypes?: Readonly<Record<string, PolicyValueType>>,
): string {
  const scope = validateDataScope(value, { resourceAttributeTypes });
  if (typeof scope.scope_digest !== "string") throw invalidRequest("DataScope scope_digest must be a string");
  return scope.scope_digest;
}

function expressionContainsParent(parent: RecordValue, child: RecordValue): boolean {
  if (canonicalEqual(parent, child)) return true;
  if (child.op !== "AND" || !Array.isArray(child.args)) return false;
  return child.args.some((item) => isRecord(item) && canonicalEqual(parent, item));
}

export function attenuateDataScope(
  parent: unknown,
  child: unknown,
  resourceAttributeTypes?: Readonly<Record<string, PolicyValueType>>,
): RecordValue | null {
  if (parent === null || parent === undefined) {
    return child === null || child === undefined
      ? null
      : validateDataScope(child, { resourceAttributeTypes });
  }
  const parsedParent = validateDataScope(parent, { resourceAttributeTypes });
  if (child === null || child === undefined) throw contractInvalid("child DataScope cannot remove a parent DataScope", "forbidden");
  const parsedChild = validateDataScope(child, { resourceAttributeTypes });
  if (parsedParent.scope_id !== parsedChild.scope_id) throw contractInvalid("child DataScope changes the scope_id", "forbidden");
  if (parsedParent.resource_type !== parsedChild.resource_type) throw contractInvalid("child DataScope changes the resource_type", "forbidden");
  if (parsedParent.policy_revision !== parsedChild.policy_revision) throw contractInvalid("child DataScope changes the policy_revision", "forbidden");
  const parentFeatures = new Set(stringArray(parsedParent.required_features, "parent DataScope required_features"));
  const childFeatures = new Set(stringArray(parsedChild.required_features, "child DataScope required_features"));
  if ([...parentFeatures].some((feature) => !childFeatures.has(feature))) {
    throw contractInvalid("child DataScope removes a required feature", "forbidden");
  }
  if (parsedParent.attribute_schema_digest !== parsedChild.attribute_schema_digest) {
    throw contractInvalid("child DataScope changes attribute mapping", "forbidden");
  }
  if (!isRecord(parsedParent.expression) || !isRecord(parsedChild.expression)
    || !expressionContainsParent(parsedParent.expression, parsedChild.expression)) {
    throw contractInvalid("child DataScope must equal parent or AND[parent,extra]", "forbidden");
  }
  return parsedChild;
}

export function compileDataScope(
  value: unknown,
  options: DataScopeCompileOptions & { readonly operations: Iterable<DataScopeOperation> },
): PolicyMaterial<DataScopePlan> {
  const mapping = options.fieldMapping;
  if (!isRecord(mapping) || !hasExactKeys(mapping, ["digest", "fields"]) || !isRecord(mapping.fields)) {
    throw invalidRequest("DataScope fieldMapping must contain exactly digest and fields");
  }
  assertDigest(mapping.digest, "DataScope fieldMapping.digest");
  const resourceAttributeTypes = policyAttributeTypes(options.resourceAttributeTypes) ?? {};
  const fieldTypes = policyAttributeTypes(mapping.fields) ?? {};
  const expectedFields = sortCanonical(Object.keys(resourceAttributeTypes));
  const actualFields = sortCanonical(Object.keys(fieldTypes));
  if (!canonicalEqual(expectedFields, actualFields)
    || expectedFields.some((name) => resourceAttributeTypes[name] !== fieldTypes[name])) {
    throw new ContractError("integrity_error", "DataScope field mapping does not exactly match resource attributes");
  }
  const scope = validateDataScope(value, { resourceAttributeTypes });
  if (scope.resource_type !== options.expectedResourceType) {
    throw invalidRequest("DataScope resource_type differs from the target action");
  }
  if (scope.policy_revision !== options.expectedPolicyRevision) {
    throw invalidRequest("DataScope policy_revision differs from the target policy");
  }
  if (scope.attribute_schema_digest !== mapping.digest) {
    throw new ContractError("integrity_error", "DataScope attribute_schema_digest differs from the deployed mapping");
  }
  const features = new Set(featureValues(options.availableFeatures, "availableFeatures"));
  if (stringArray(scope.required_features, "DataScope required_features").some((feature) => !features.has(feature))) {
    throw invalidRequest("DataScope requires an unavailable feature");
  }
  for (const [name, declaredType] of Object.entries(resourceAttributeTypes)) {
    if (mapping.fields[name] !== declaredType) {
      throw new ContractError("integrity_error", "DataScope field mapping differs for " + name);
    }
  }
  const requested = [...new Set(operationValues(options.operations, "operations"))];
  if (requested.length === 0 || requested.some((operation) => !DATA_SCOPE_OPERATIONS.has(operation))) {
    throw invalidRequest("DataScope operations are empty or unsupported");
  }
  const sortedOperations = sortCanonical(requested);
  const plan: DataScopePlan = {
    schema: "omni.foundation.data-scope-plan.v1",
    scope_digest: stringField(scope, "scope_digest"),
    resource_type: stringField(scope, "resource_type"),
    policy_revision: stringField(scope, "policy_revision"),
    predicate: isRecord(scope.expression) ? structuredClone(scope.expression) : (() => { throw invalidRequest("DataScope expression must be an object"); })(),
    operations: sortedOperations,
  };
  return {
    value: plan,
    canonical: canonicalize(plan),
    digest: domainDigest(catalogDomain("data_scope_plan_digest_domain"), plan),
  };
}

export function runDataScopedQuery<T>(
  value: unknown,
  options: DataScopeCompileOptions,
  operation: DataScopeOperation,
  execute: (plan: DataScopePlan) => T,
): T {
  const plan = compileDataScope(value, { ...options, operations: [operation] });
  return execute(plan.value);
}

export function runPolicyOperation(operation: string, value: unknown): PolicyOperationResult {
  try {
    const input = parseInput(value);
    if (!isRecord(input)) throw invalidRequest("policy operation value must be an object");
    assertPolicyOperationFields(operation, input);
    let material: { readonly canonical: Uint8Array; readonly digest: string } | undefined;
    let canonical: Uint8Array | undefined;
    let digest: string | null = null;
    if (operation === "policy_scope_validate") {
      canonical = canonicalize(validatePolicyScope(input));
    } else if (operation === "policy_expr_validate") {
      const attributeTypes = policyAttributeTypes(input.resource_attribute_types);
      canonical = canonicalize(validatePolicyExpr(input, { resourceAttributeTypes: attributeTypes }));
    } else if (operation === "hook_expression_validate") {
      canonical = canonicalize(validateHookExpression(input, policyAttributeTypes(input.resource_attribute_types)));
    } else if (operation === "data_scope_digest") {
      const scope = validateDataScope(input, {
        resourceAttributeTypes: policyAttributeTypes(input.resource_attribute_types),
      });
      canonical = canonicalize(scope);
      digest = stringField(scope, "scope_digest");
    } else if (operation === "data_scope_compile") {
      const attributeTypes = policyAttributeTypes(input.resource_attribute_types);
      if (attributeTypes === undefined) throw invalidRequest("resource_attribute_types must be an object");
      material = compileDataScope(input.value, {
        fieldMapping: input.field_mapping as DataScopeCompileOptions["fieldMapping"],
        resourceAttributeTypes: attributeTypes,
        availableFeatures: stringArray(input.available_features, "available_features"),
        expectedResourceType: stringField(input, "expected_resource_type"),
        expectedPolicyRevision: stringField(input, "expected_policy_revision"),
        operations: stringArray(input.operations, "operations") as DataScopeOperation[],
      });
    } else if (operation === "delegation_constraints_validate") {
      const [resourceConstraints, dataScopeValue] = validateDelegationConstraints(
        input.resource_constraints,
        input.data_scope,
        input.data_scope_digest,
        {
          parentResourceConstraints: input.parent_resource_constraints,
          parentDataScope: input.parent_data_scope,
          resourceAttributeTypes: policyAttributeTypes(input.resource_attribute_types),
        },
      );
      canonical = canonicalize({ data_scope: dataScopeValue, resource_constraints: resourceConstraints });
    } else if (operation === "policy_source_digest") {
      material = policySourceMaterial({
        scope: input.scope,
        sourceKind: input.source_kind as "ROLE_BINDING" | "DIRECT",
        roleDefinition: input.role_definition,
        roleBinding: input.role_binding,
        permission: input.permission,
        directRule: input.direct_rule,
        resourceAttributeTypes: policyAttributeTypes(input.resource_attribute_types),
      });
    } else if (operation === "policy_composition_digest") {
      material = policyCompositionMaterial({
        scope: input.scope,
        rbacCompilerOwner: stringField(input, "rbac_compiler_owner"),
        rbacCompilerVersion: stringField(input, "rbac_compiler_version"),
        rbacCompilerRevision: stringField(input, "rbac_compiler_revision"),
        policyDependencies: arrayValue(input.policy_dependencies, "policy_dependencies"),
      });
    } else if (operation === "policy_fragment_digest") {
      const fragment = normalizePolicyFragment(input);
      material = {
        canonical: canonicalize(fragment),
        digest: domainDigest(catalogDomain("policy_fragment_digest_domain"), fragment),
      };
    } else if (operation === "policy_rbac_inputs_digest") {
      material = policyRbacInputsMaterial(
        arrayValue(input.inputs, "inputs"),
        policyAttributeTypes(input.resource_attribute_types),
      );
    } else if (operation === "policy_rbac_compile") {
      material = compilePolicyFragment({
        scope: input.scope,
        policyRevision: stringField(input, "policy_revision"),
        roleDefinitions: arrayValue(input.role_definitions, "role_definitions"),
        roleBindings: arrayValue(input.role_bindings, "role_bindings"),
        effectiveActions: input.effective_actions === undefined
          ? undefined
          : arrayValue(input.effective_actions, "effective_actions"),
        effectiveNow: stringField(input, "effective_now"),
        resourceAttributeTypes: policyAttributeTypes(input.resource_attribute_types),
      });
    } else if (operation === "policy_bundle_compile") {
      material = compilePolicyBundle(input);
    } else if (operation === "policy_bundle_validate") {
      if (input.manifest_actions !== undefined && !isRecord(input.manifest_actions)) {
        throw invalidRequest("manifest_actions must be an object");
      }
      material = validatePolicyBundle(input.value, {
        fragments: input.fragments === undefined ? undefined : arrayValue(input.fragments, "fragments"),
        rbacInputs: input.rbac_inputs === undefined ? undefined : arrayValue(input.rbac_inputs, "rbac_inputs"),
        manifestActions: input.manifest_actions as Readonly<Record<string, string>>,
        resourceAttributeTypes: policyAttributeTypes(input.resource_attribute_types),
      });
    } else if (operation === "policy_decision") {
      if (!isRecord(input.environment)) throw invalidRequest("environment must be an object");
      material = evaluatePolicyBundle(input.value, {
        environment: input.environment as Readonly<Record<string, unknown>>,
        effectiveNow: stringField(input, "effective_now"),
        resourceAttributeTypes: policyAttributeTypes(input.resource_attribute_types),
        maxInstructions: input.max_instructions as number | undefined,
        maxDurationMs: input.max_duration_ms as number | undefined,
      }) as unknown as PolicyMaterial;
    } else if (operation === "policy_head_validate") {
      if (input.checkpoint !== undefined && !isRecord(input.checkpoint)) {
        throw invalidRequest("checkpoint must be an object");
      }
      material = validatePolicyHead(input.value, {
        bundle: input.bundle,
        checkpoint: input.checkpoint as Readonly<Record<string, unknown>> | undefined,
        previous: input.previous,
      });
    } else if (operation === "authorization_data_scope_validate") {
      if (input.expected_resource_instance_digest !== undefined
        && input.expected_resource_instance_digest !== null
        && typeof input.expected_resource_instance_digest !== "string") {
        throw invalidRequest("expected_resource_instance_digest must be a string or null");
      }
      if (input.policy_revision !== undefined && input.policy_revision !== null
        && typeof input.policy_revision !== "string") {
        throw invalidRequest("policy_revision must be a string when provided");
      }
      material = validateAuthorizationDataScope(input.value, {
        effectiveAction: input.effective_action,
        resourceDescriptor: input.resource_descriptor,
        declaredFields: stringArray(input.declared_fields, "declared_fields"),
        expectedResourceInstanceDigest: input.expected_resource_instance_digest as string | null | undefined ?? null,
        policyRevision: input.policy_revision as string | null | undefined ?? undefined,
      });
    }
    if (material !== undefined) {
      canonical = material.canonical;
      digest = material.digest;
    }
    return {
      accepted: true,
      error_code: null,
      canonical_hex: canonical === undefined ? null : canonicalHex(canonical),
      digest,
    };
  } catch (error) {
    if (!(error instanceof ContractError) && !(error instanceof TypeError)) throw error;
    return {
      accepted: false,
      error_code: error instanceof ContractError ? error.error_code : "invalid_request",
      canonical_hex: null,
      digest: null,
    };
  }
}

function assertPolicyOperationFields(operation: string, input: RecordValue): void {
  const shape = POLICY_OPERATION_FIELDS[operation];
  if (shape === undefined) throw invalidRequest("unknown policy operation: " + operation);
  const fields = Object.keys(input);
  if (shape.required.some((field) => !Object.hasOwn(input, field))
    || fields.some((field) => !shape.allowed.includes(field))) {
    throw invalidRequest("policy operation input is not closed for " + operation);
  }
}

function policyAttributeTypes(value: unknown): Readonly<Record<string, PolicyValueType>> | undefined {
  if (value === undefined || value === null) return undefined;
  if (!isRecord(value)) throw invalidRequest("resource_attribute_types must be an object");
  const result: Record<string, PolicyValueType> = {};
  for (const name of sortCanonical(Object.keys(value))) {
    if (!RESOURCE_ATTRIBUTE_NAME.test(name)) {
      throw invalidRequest("resource_attribute_types contains an invalid attribute name");
    }
    const rawType = value[name];
    if (typeof rawType !== "string" || !POLICY_VALUE_TYPES.has(rawType as PolicyValueType)) {
      throw invalidRequest("resource_attribute_types contains an unsupported type");
    }
    result[name] = rawType as PolicyValueType;
  }
  return result;
}

function policyResourceTypes(value: unknown): string[] {
  const resourceTypes = stringArray(value, "resource_attribute_types");
  for (const resourceType of resourceTypes) {
    if (!RESOURCE_TYPE_URN.test(resourceType)) {
      throw invalidRequest("resource_attribute_types contains an invalid resource type URN");
    }
  }
  if (new Set(resourceTypes).size !== resourceTypes.length) {
    throw invalidRequest("resource_attribute_types must contain unique resource type URNs");
  }
  return sortCanonical(resourceTypes);
}

function actualPolicyResourceTypes(
  rules: readonly RecordValue[],
  effectiveActions: readonly RecordValue[],
): string[] {
  const result = new Set(effectiveActions.map((item) => stringField(item, "resource_type")));
  for (const rule of rules) {
    for (const resourceType of stringArray(rule.resource_types, "rule.resource_types")) {
      result.add(resourceType);
    }
  }
  return sortCanonical([...result]);
}

function resourceAttributeNamesInExpression(expression: unknown): string[] {
  const result: string[] = [];
  for (const node of expressionNodes(expression)) {
    if (node.source === "RESOURCE_ATTRIBUTE") result.push(stringField(node, "name"));
  }
  return result;
}

function resourceAttributeNamesInRulesAndInputs(
  rules: readonly RecordValue[],
  inputs: readonly RecordValue[],
): string[] {
  const result = new Set<string>();
  const collectRule = (rule: RecordValue): void => {
    for (const name of resourceAttributeNamesInExpression(rule.conditions)) result.add(name);
    if (isRecord(rule.data_scope)) {
      for (const name of resourceAttributeNamesInExpression(rule.data_scope.expression)) result.add(name);
    }
  };
  for (const rule of rules) collectRule(rule);
  for (const input of inputs) {
    for (const rawRole of arrayValue(input.role_definitions, "role_definitions")) {
      if (!isRecord(rawRole)) throw invalidRequest("RoleDefinition must be an object");
      for (const rawPermission of arrayValue(rawRole.permissions, "permissions")) {
        if (!isRecord(rawPermission)) throw invalidRequest("RolePermission must be an object");
        for (const name of resourceAttributeNamesInExpression(rawPermission.conditions)) result.add(name);
        if (isRecord(rawPermission.data_scope)) {
          for (const name of resourceAttributeNamesInExpression(rawPermission.data_scope.expression)) result.add(name);
        }
      }
    }
  }
  return sortCanonical([...result]);
}

function arrayValue(value: unknown, label: string): readonly unknown[] {
  if (!Array.isArray(value)) throw invalidRequest(label + " must be an array");
  return value;
}

export function policySourceMaterial(
  input: {
    readonly scope: unknown;
    readonly sourceKind: "ROLE_BINDING" | "DIRECT";
    readonly roleDefinition?: unknown;
    readonly roleBinding?: unknown;
    readonly permission?: unknown;
    readonly directRule?: unknown;
    readonly resourceAttributeTypes?: Readonly<Record<string, PolicyValueType>> | undefined;
  },
): PolicyMaterial {
  const scope = validatePolicyScope(input.scope);
  let body: RecordValue;
  if (input.sourceKind === "ROLE_BINDING") {
    if (input.roleDefinition === undefined || input.roleBinding === undefined || input.permission === undefined
      || input.directRule !== undefined) {
      throw invalidRequest("ROLE_BINDING source requires roleDefinition, roleBinding and permission");
    }
    body = {
      scope,
      role_definition: validateRoleDefinition(input.roleDefinition, input.resourceAttributeTypes),
      role_binding: validateRoleBinding(input.roleBinding),
      permission: validateRolePermission(input.permission, input.resourceAttributeTypes),
    };
  } else if (input.sourceKind === "DIRECT") {
    if (!isRecord(input.directRule) || input.roleDefinition !== undefined
      || input.roleBinding !== undefined || input.permission !== undefined) {
      throw invalidRequest("DIRECT source requires only a direct rule body");
    }
    body = { scope, direct_rule: structuredClone(input.directRule) };
  } else {
    throw invalidRequest("policy sourceKind is not supported");
  }
  return {
    value: body,
    canonical: canonicalize(body),
    digest: domainDigest(catalogDomain("policy_source_digest_domain"), body),
  };
}

export function policySourceDigest(input: Parameters<typeof policySourceMaterial>[0]): string {
  return policySourceMaterial(input).digest;
}

export function policyCompositionMaterial(input: {
  readonly scope: unknown;
  readonly rbacCompilerOwner: string;
  readonly rbacCompilerVersion: string;
  readonly rbacCompilerRevision: string;
  readonly policyDependencies: readonly unknown[];
}): PolicyMaterial {
  if (input.rbacCompilerVersion !== "rbac-to-policy.v1") {
    throw invalidRequest("rbacCompilerVersion must equal rbac-to-policy.v1");
  }
  assertRevision(input.rbacCompilerRevision, "rbacCompilerRevision");
  const body = {
    scope: validatePolicyScope(input.scope),
    rbac_compiler_owner: input.rbacCompilerOwner,
    rbac_compiler_version: input.rbacCompilerVersion,
    rbac_compiler_revision: input.rbacCompilerRevision,
    policy_dependencies: structuredClone(input.policyDependencies),
  };
  return {
    value: body,
    canonical: canonicalize(body),
    digest: domainDigest(catalogDomain("policy_composition_digest_domain"), body),
  };
}

export function policyCompositionDigest(input: Parameters<typeof policyCompositionMaterial>[0]): string {
  return policyCompositionMaterial(input).digest;
}

export function validateRolePermission(
  value: unknown,
  resourceAttributeTypes?: Readonly<Record<string, PolicyValueType>>,
): RecordValue {
  const permission = validateSchema(value, "RolePermission");
  permission.actions = sortCanonical(stringArray(permission.actions, "RolePermission actions"));
  permission.resource_types = sortCanonical(stringArray(permission.resource_types, "RolePermission resource_types"));
  if (permission.conditions !== null) {
    if (!isRecord(permission.conditions)) throw invalidRequest("RolePermission conditions must be an object or null");
    permission.conditions = validatePolicyExpr(permission.conditions, { resourceAttributeTypes });
  }
  if (permission.data_scope !== null) {
    permission.data_scope = validateDataScope(permission.data_scope, { resourceAttributeTypes });
  }
  if (permission.field_projection !== null) {
    if (!isRecord(permission.field_projection)) throw invalidRequest("RolePermission field_projection must be an object or null");
    permission.field_projection.fields = sortCanonical(
      stringArray(permission.field_projection.fields, "field_projection.fields"),
    );
  }
  return permission;
}

export function validateRoleDefinition(
  value: unknown,
  resourceAttributeTypes?: Readonly<Record<string, PolicyValueType>>,
): RecordValue {
  const role = validateSchema(value, "RoleDefinition");
  role.scope = validatePolicyScope(role.scope);
  assertRevision(role.role_revision, "role_revision");
  const permissions = role.permissions;
  if (!Array.isArray(permissions)) throw invalidRequest("RoleDefinition permissions must be an array");
  role.permissions = sortCanonical(
    permissions.map((permission) => validateRolePermission(permission, resourceAttributeTypes)),
  );
  rejectDuplicateIdentities(
    role.permissions as RecordValue[],
    ["permission_id"],
    "RoleDefinition permissions",
  );
  if (role.not_before !== null) assertTime(role.not_before, "role.not_before");
  if (role.expires_at !== null) assertTime(role.expires_at, "role.expires_at");
  if (role.not_before !== null && role.expires_at !== null
    && timeMs(role.not_before, "role.not_before") >= timeMs(role.expires_at, "role.expires_at")) {
    throw invalidRequest("RoleDefinition time window is empty");
  }
  return role;
}

export function validateRoleBinding(value: unknown): RecordValue {
  const binding = validateSchema(value, "RoleBinding");
  binding.scope = validatePolicyScope(binding.scope);
  assertRevision(binding.role_binding_revision, "role_binding_revision");
  assertRevision(binding.role_definition_revision, "role_definition_revision");
  if (binding.not_before !== null) assertTime(binding.not_before, "binding.not_before");
  if (binding.expires_at !== null) assertTime(binding.expires_at, "binding.expires_at");
  if (binding.not_before !== null && binding.expires_at !== null
    && timeMs(binding.not_before, "binding.not_before") >= timeMs(binding.expires_at, "binding.expires_at")) {
    throw invalidRequest("RoleBinding time window is empty");
  }
  return binding;
}

export function rbacInputDigest(input: {
  readonly scope: unknown;
  readonly roleDefinitions: readonly unknown[];
  readonly roleBindings: readonly unknown[];
  readonly resourceAttributeTypes?: Readonly<Record<string, PolicyValueType>> | undefined;
}): string {
  const scope = validatePolicyScope(input.scope);
  const roles = sortCanonical(
    input.roleDefinitions.map((role) => validateRoleDefinition(role, input.resourceAttributeTypes)),
  );
  const bindings = sortCanonical(input.roleBindings.map(validateRoleBinding));
  rejectDuplicateIdentities(roles, ["role_id", "role_revision"], "RBAC role definitions");
  rejectDuplicateIdentities(bindings, ["role_binding_id", "role_binding_revision"], "RBAC role bindings");
  if ([...roles, ...bindings].some((item) => !canonicalEqual(item.scope, scope))) {
    throw invalidRequest("RBAC input contains a role or binding outside its source scope");
  }
  return domainDigest(catalogDomain("rbac_input_digest_domain"), {
    role_definitions: roles,
    role_bindings: bindings,
  });
}

export function policyRbacInputsMaterial(
  inputs: readonly unknown[],
  resourceAttributeTypes?: Readonly<Record<string, PolicyValueType>>,
): PolicyMaterial {
  if (!Array.isArray(inputs) || inputs.length < 1 || inputs.length > 3) {
    throw invalidRequest("PolicyRBACInputs must contain 1..3 scoped inputs");
  }
  const parsed = inputs.map((item) => {
    const value = validateSchema(item, "PolicyRBACInput");
    const scope = validatePolicyScope(value.scope);
    const definitions = value.role_definitions;
    const bindingsValue = value.role_bindings;
    if (!Array.isArray(definitions) || !Array.isArray(bindingsValue)) {
      throw invalidRequest("PolicyRBACInput role arrays are invalid");
    }
    const roles = definitions.map((role) => validateRoleDefinition(role, resourceAttributeTypes));
    const bindings = bindingsValue.map(validateRoleBinding);
    if (roles.some((role) => !canonicalEqual(role.scope, scope))
      || bindings.some((binding) => !canonicalEqual(binding.scope, scope))) {
      throw new ContractError("integrity_error", "PolicyRBACInput contains a role or binding from another scope");
    }
    rejectDuplicateIdentities(roles, ["role_id", "role_revision"], "PolicyRBACInput roles");
    rejectDuplicateIdentities(bindings, ["role_binding_id", "role_binding_revision"], "PolicyRBACInput bindings");
    return {
      scope,
      role_definitions: sortCanonical(roles),
      role_bindings: sortCanonical(bindings),
    };
  }).sort((left, right) => parentScopeRank(left.scope) - parentScopeRank(right.scope));
  const scopeKeys = parsed.map((item) => stringField(item.scope, "scope_key"));
  if (new Set(scopeKeys).size !== scopeKeys.length) throw invalidRequest("PolicyRBACInputs contains duplicate scopes");
  return {
    value: { inputs: parsed },
    canonical: canonicalize(parsed),
    digest: domainDigest(catalogDomain("policy_rbac_inputs_digest_domain"), parsed),
  };
}

export function policyRbacInputsDigest(
  inputs: readonly unknown[],
  resourceAttributeTypes?: Readonly<Record<string, PolicyValueType>>,
): string {
  return policyRbacInputsMaterial(inputs, resourceAttributeTypes).digest;
}

function assertRbacInputsMatchDependencies(
  inputs: readonly RecordValue[],
  dependencies: readonly RecordValue[],
  resourceAttributeTypes?: Readonly<Record<string, PolicyValueType>>,
): void {
  const inputsByScope = new Map<string, RecordValue>();
  for (const input of inputs) {
    const scope = validatePolicyScope(input.scope);
    const key = stringField(scope, "scope_key");
    if (inputsByScope.has(key)) {
      throw new ContractError("integrity_error", "RBAC inputs contain duplicate dependency scopes");
    }
    inputsByScope.set(key, input);
  }
  for (const dependency of dependencies) {
    const dependencyScope = validatePolicyScope(dependency.scope);
    const key = stringField(dependencyScope, "scope_key");
    const input = inputsByScope.get(key);
    if (input === undefined) {
      throw new ContractError("integrity_error", "RBAC inputs do not exactly match PolicyBundle dependencies");
    }
    const roles = input.role_definitions;
    const bindings = input.role_bindings;
    if (!Array.isArray(roles) || !Array.isArray(bindings)) {
      throw invalidRequest("PolicyRBACInput arrays are invalid");
    }
    if (rbacInputDigest({
      scope: dependencyScope,
      roleDefinitions: roles,
      roleBindings: bindings,
      resourceAttributeTypes,
    }) !== dependency.rbac_input_digest) {
      throw new ContractError("integrity_error", "PolicyDependency rbac_input_digest mismatch");
    }
    inputsByScope.delete(key);
  }
  if (inputsByScope.size !== 0) {
    throw new ContractError("integrity_error", "RBAC inputs contain an extra dependency scope");
  }
}

function parentScopeRank(scope: unknown): number {
  const value = scopeRecord(scope);
  if (value.scope_type === "GLOBAL") return 0;
  if (value.scope_type === "TENANT") return 1;
  if (value.scope_type === "CALLER") return 2;
  throw invalidRequest("PolicyScope type is not supported");
}

function roleBindingValid(binding: RecordValue, role: RecordValue): boolean {
  if (role.state !== "ACTIVE" || binding.state !== "ACTIVE") return false;
  const roleStart = role.not_before === null ? null : timeMs(role.not_before, "role.not_before");
  const roleEnd = role.expires_at === null ? null : timeMs(role.expires_at, "role.expires_at");
  const bindingStart = binding.not_before === null ? null : timeMs(binding.not_before, "binding.not_before");
  const bindingEnd = binding.expires_at === null ? null : timeMs(binding.expires_at, "binding.expires_at");
  if (roleStart !== null && bindingStart !== null && bindingStart < roleStart) {
    throw invalidRequest("RoleBinding starts before its RoleDefinition");
  }
  if (roleEnd !== null && bindingEnd !== null && bindingEnd > roleEnd) {
    throw invalidRequest("RoleBinding expires after its RoleDefinition");
  }
  return true;
}

function expressionNodes(value: unknown): RecordValue[] {
  if (!isRecord(value)) return [];
  if (value.kind === "ATTR") return [value];
  if (typeof value.op !== "string" || !Array.isArray(value.args)) return [];
  return value.args.flatMap(expressionNodes);
}

function featuresInExpression(expression: unknown): string[] {
  const features = new Set<string>();
  for (const node of expression === null ? [] : expressionNodes(expression)) {
    if (node.source === "RESOURCE_ATTRIBUTE") features.add("resource-attributes-v1");
    if (node.source === "RESOURCE_INSTANCE") features.add("resource-instance-digest-v1");
  }
  return [...features];
}

function derivedDataScopeFeatures(expression: RecordValue): Set<string> {
  const features = new Set<string>();
  const visit = (value: RecordValue): void => {
    if (value.kind === "ATTR") {
      if (value.source === "RESOURCE_ATTRIBUTE") features.add("resource-attributes-v1");
      if (value.source === "RESOURCE_INSTANCE") features.add("resource-instance-digest-v1");
      return;
    }
    if (value.kind === "LITERAL") return;
    const op = value.op;
    const args = value.args;
    if (typeof op !== "string" || !DATA_SCOPE_OPERATORS.has(op) || !Array.isArray(args)) {
      throw invalidRequest("DataScope expression contains an unsupported operator");
    }
    for (const child of args) {
      if (!isRecord(child)) throw invalidRequest("DataScope expression operand must be an object");
      visit(child);
    }
  };
  visit(expression);
  return features;
}

function derivedRuleFeatures(rule: RecordValue): Set<string> {
  const features = new Set<string>();
  if (rule.rule_origin === "ROLE_BINDING") features.add("policy-rbac-v1");
  if (rule.conditions !== null || rule.data_scope !== null) features.add("policy-ast-v1");
  for (const feature of featuresInExpression(rule.conditions)) features.add(feature);
  if (isRecord(rule.data_scope)) {
    for (const feature of stringArray(rule.data_scope.required_features, "DataScope required_features")) {
      features.add(feature);
    }
    for (const feature of featuresInExpression(rule.data_scope.expression)) features.add(feature);
  }
  if (rule.effect === "APPROVAL_REQUIRED") features.add("approval-grant-v1");
  return features;
}

function supportedPolicyFeatures(): Set<string> {
  const values = generatedValues.features;
  if (!Array.isArray(values) || values.some((feature) => typeof feature !== "string")) {
    throw invalidRequest("catalog features must be a string array");
  }
  return new Set(values as string[]);
}

function rejectUnsupportedFeatures(features: Iterable<string>): void {
  const supported = supportedPolicyFeatures();
  const unsupported = [...features].filter((feature) => !supported.has(feature));
  if (unsupported.length > 0) {
    throw invalidRequest("Policy requires unsupported features: " + sortCanonical(unsupported).join(", "));
  }
}

function featureValues(value: Iterable<string>, label: string): string[] {
  if (value === null || value === undefined || typeof value === "string"
    || typeof (value as { readonly [Symbol.iterator]?: unknown })[Symbol.iterator] !== "function") {
    throw invalidRequest(label + " must be an iterable of feature names");
  }
  return sortCanonical([...value].map((feature) => assertFeature(feature)));
}

function operationValues(value: Iterable<DataScopeOperation>, label: string): DataScopeOperation[] {
  if (value === null || value === undefined || typeof value === "string"
    || typeof (value as { readonly [Symbol.iterator]?: unknown })[Symbol.iterator] !== "function") {
    throw invalidRequest(label + " must be an iterable of operations");
  }
  const values = [...value];
  if (values.some((operation) => typeof operation !== "string" || !DATA_SCOPE_OPERATIONS.has(operation))) {
    throw invalidRequest("DataScope operations are empty or unsupported");
  }
  return sortCanonical(values);
}

export function compilePolicyFragment(options: CompilePolicyFragmentOptions): PolicyMaterial {
  const scope = validatePolicyScope(options.scope);
  assertRevision(options.policyRevision, "policy_revision");
  const now = timeMs(options.effectiveNow, "effectiveNow");
  const roles = sortCanonical(
    options.roleDefinitions.map((role) => validateRoleDefinition(role, options.resourceAttributeTypes)),
  );
  const bindings = sortCanonical(options.roleBindings.map(validateRoleBinding));
  rejectDuplicateIdentities(roles, ["role_id", "role_revision"], "RBAC role definitions");
  rejectDuplicateIdentities(bindings, ["role_binding_id", "role_binding_revision"], "RBAC role bindings");
  if ([...roles, ...bindings].some((item) => !canonicalEqual(item.scope, scope))) {
    throw invalidRequest("RBAC compiler input contains a role or binding outside its scope");
  }
  const rolesById = new Map<string, RecordValue[]>();
  for (const role of roles) {
    const id = stringField(role, "role_id");
    rolesById.set(id, [...(rolesById.get(id) ?? []), role]);
  }
  const rules: RecordValue[] = [];
  for (const binding of bindings) {
    const candidates = rolesById.get(stringField(binding, "role_id")) ?? [];
    const role = candidates.find((item) => item.role_revision === binding.role_definition_revision);
    if (role === undefined) {
      if (binding.state === "ACTIVE") throw invalidRequest("ACTIVE RoleBinding references a missing role revision");
      continue;
    }
    if (!roleBindingValid(binding, role)) continue;
    if (role.not_before !== null && now < timeMs(role.not_before, "role.not_before")) continue;
    if (role.expires_at !== null && now >= timeMs(role.expires_at, "role.expires_at")) continue;
    if (binding.not_before !== null && now < timeMs(binding.not_before, "binding.not_before")) continue;
    if (binding.expires_at !== null && now >= timeMs(binding.expires_at, "binding.expires_at")) continue;
    const permissions = role.permissions;
    if (!Array.isArray(permissions)) throw invalidRequest("RoleDefinition permissions must be an array");
    for (const permission of permissions) {
      if (!isRecord(permission)) throw invalidRequest("RolePermission must be an object");
      const identity = {
        scope_key: scope.scope_key,
        role_binding_id: binding.role_binding_id,
        role_binding_revision: binding.role_binding_revision,
        role_id: role.role_id,
        role_definition_revision: role.role_revision,
        permission_id: permission.permission_id,
      };
      const ruleId = "rb-" + domainDigest("omni.foundation.rbac-rule-id.v1", identity).slice("sha256:".length);
      const sourceDigest = policySourceDigest({
        scope,
        sourceKind: "ROLE_BINDING",
        roleDefinition: role,
        roleBinding: binding,
        permission,
        resourceAttributeTypes: options.resourceAttributeTypes,
      });
      const starts = sortCanonical(
        [binding.not_before, role.not_before].filter((value): value is string => value !== null),
      );
      const ends = sortCanonical(
        [binding.expires_at, role.expires_at].filter((value): value is string => value !== null),
      );
      const requiredFeatures = new Set<string>(["policy-rbac-v1"]);
      if (permission.conditions !== null || permission.data_scope !== null) {
        requiredFeatures.add("policy-ast-v1");
      }
      for (const feature of featuresInExpression(permission.conditions)) requiredFeatures.add(feature);
      if (isRecord(permission.data_scope) && Array.isArray(permission.data_scope.required_features)) {
        for (const feature of permission.data_scope.required_features) requiredFeatures.add(assertFeature(feature));
        for (const feature of featuresInExpression(permission.data_scope.expression)) requiredFeatures.add(feature);
      }
      rejectUnsupportedFeatures(requiredFeatures);
      rules.push({
        rule_id: ruleId,
        rule_revision: binding.role_binding_revision,
        rule_origin: "ROLE_BINDING",
        effect: "ALLOW",
        principal_selector: structuredClone(binding.principal_selector),
        module_ids: [],
        actions: structuredClone(permission.actions),
        resource_types: structuredClone(permission.resource_types),
        conditions: structuredClone(permission.conditions),
        data_scope: structuredClone(permission.data_scope),
        field_projection: structuredClone(permission.field_projection),
        approval_template_id: null,
        approval_template_revision: null,
        source_role_binding_id: binding.role_binding_id,
        source_role_binding_revision: binding.role_binding_revision,
        source_role_definition_revision: role.role_revision,
        source_permission_id: permission.permission_id,
        source_scope: structuredClone(scope),
        source_revision: binding.role_binding_revision,
        source_digest: sourceDigest,
        not_before: starts.at(-1) ?? null,
        expires_at: ends[0] ?? null,
        required_features: sortCanonical([...requiredFeatures]),
      });
    }
  }
  const sortedRules = sortCanonical(rules);
  const fragment = {
    scope,
    policy_revision: options.policyRevision,
    rules: sortedRules,
    effective_actions: sortCanonical((options.effectiveActions ?? []).map((item) => structuredClone(item))),
  };
  return {
    value: fragment,
    canonical: canonicalize(fragment),
    digest: domainDigest(catalogDomain("policy_fragment_digest_domain"), fragment),
  };
}

function normalizePolicyFragment(value: unknown): RecordValue {
  const fragment = validateSchema(value, "PolicyFragment");
  fragment.scope = validatePolicyScope(fragment.scope);
  const rules = fragment.rules;
  const actions = fragment.effective_actions;
  if (!Array.isArray(rules) || !Array.isArray(actions)) throw invalidRequest("PolicyFragment arrays are invalid");
  fragment.rules = sortCanonical(rules);
  fragment.effective_actions = sortCanonical(actions);
  const ruleKeys = (fragment.rules as RecordValue[]).map(
    (rule) => stringField(rule.source_scope as RecordValue, "scope_key") + "\u0000" + stringField(rule, "rule_id"),
  );
  if (new Set(ruleKeys).size !== ruleKeys.length) {
    throw invalidRequest("PolicyFragment contains duplicate rule identities");
  }
  return fragment;
}

export function policyFragmentDigest(value: unknown): string {
  return domainDigest(catalogDomain("policy_fragment_digest_domain"), normalizePolicyFragment(value));
}

function mergeEffectiveActions(values: readonly unknown[]): RecordValue[] {
  const byAction = new Map<string, RecordValue>();
  for (const value of values) {
    if (!isRecord(value)) throw invalidRequest("EffectiveActionDescriptor must be an object");
    const descriptor = structuredClone(value);
    const action = stringField(descriptor, "action");
    const existing = byAction.get(action);
    if (existing === undefined) {
      byAction.set(action, descriptor);
      continue;
    }
    if (descriptor.manifest_digest !== existing.manifest_digest
      || descriptor.approval_template_id !== existing.approval_template_id
      || descriptor.approval_template_revision !== existing.approval_template_revision) {
      throw invalidRequest("one action maps to conflicting Manifest or approval bindings");
    }
    const existingCategory = categoryRank(existing.effective_category);
    const descriptorCategory = categoryRank(descriptor.effective_category);
    const selected = structuredClone(existingCategory >= descriptorCategory ? existing : descriptor);
    selected.effective_category = existingCategory >= descriptorCategory
      ? existing.effective_category
      : descriptor.effective_category;
    const stale = [existing.effective_max_stale_ms, descriptor.effective_max_stale_ms];
    if (!stale.every((item) => typeof item === "number" && Number.isSafeInteger(item))) {
      throw invalidRequest("effective_max_stale_ms must be an integer");
    }
    selected.effective_max_stale_ms = Math.min(...stale as number[]);
    byAction.set(action, selected);
  }
  const result = sortCanonical([...byAction.keys()]).map((action) => byAction.get(action)!);
  for (const descriptor of result) {
    if (descriptor.effective_category === "CRITICAL_APPROVAL") {
      for (const field of [
        "approval_template_id", "approval_template_revision", "oa_capability",
        "approval_request_action", "approval_request_field_projection",
      ]) {
        if (descriptor[field] === null) throw invalidRequest("CRITICAL_APPROVAL promotion lacks an approval binding");
      }
    }
    const body = Object.fromEntries(Object.entries(descriptor).filter(([key]) => key !== "action_descriptor_digest"));
    descriptor.action_descriptor_digest = domainDigest("omni.foundation.effective-action-descriptor.v1", body);
  }
  return result;
}

function categoryRank(value: unknown): number {
  if (typeof value !== "string" || !Object.hasOwn(CATEGORY_RANK, value)) throw invalidRequest("action category is unsupported");
  return CATEGORY_RANK[value as keyof typeof CATEGORY_RANK];
}

function manifestSetDigest(
  rules: readonly RecordValue[],
  effectiveActions: readonly RecordValue[],
  manifestActions?: Readonly<Record<string, string>>,
): string {
  const mapped = new Map(effectiveActions.map((item) => [stringField(item, "action"), stringField(item, "manifest_digest")]));
  const referenced = new Set(rules.flatMap((rule) => stringArray(rule.actions, "rule actions")));
  for (const action of referenced) {
    if (!mapped.has(action)) {
      throw invalidRequest("rule action does not have one matching EffectiveActionDescriptor and Manifest");
    }
  }
  const allActions = new Set([...referenced, ...mapped.keys()]);
  if (manifestActions !== undefined) {
    if (!isRecord(manifestActions)) {
      throw new ContractError("integrity_error", "external manifest_actions must be an action-to-digest object");
    }
    if (Object.values(manifestActions).some((digest) => typeof digest !== "string")) {
      throw new ContractError("integrity_error", "external manifest_actions contains a non-string digest");
    }
    const actualActions = sortCanonical(Object.keys(manifestActions));
    const expectedActions = sortCanonical([...allActions]);
    if (canonicalHex(actualActions) !== canonicalHex(expectedActions)) {
      throw new ContractError("integrity_error", "manifest_actions must exactly cover the effective action set");
    }
    for (const action of expectedActions) {
      if (manifestActions[action] !== mapped.get(action)) {
        throw new ContractError("integrity_error", "manifest_actions contains a mismatched Manifest digest");
      }
    }
  }
  const entries = sortCanonical(
    [...allActions].map((action) => ({ manifest_digest: mapped.get(action)!, action })),
  );
  return domainDigest("omni.foundation.manifest-set.v1", entries);
}

function validateDependencies(scope: RecordValue, values: unknown): RecordValue[] {
  if (!Array.isArray(values) || values.length !== expectedDependencies(scope).length) {
    throw invalidRequest("policy_dependencies do not match the complete target scope");
  }
  const dependencies = values.map((value) => {
    const dependency = validateSchema(value, "PolicyDependency");
    dependency.scope = validatePolicyScope(dependency.scope);
    assertRevision(dependency.revision, "PolicyDependency.revision");
    if (!isRecord(dependency.scope) || !scopeMember(dependency.scope, scope)) {
      throw new ContractError("integrity_error", "PolicyDependency leaks another tenant/caller scope");
    }
    return dependency;
  });
  const expected = expectedDependencies(scope);
  if (dependencies.some((dependency, index) => (dependency.scope as RecordValue).scope_type !== expected[index])) {
    throw invalidRequest("policy_dependencies are missing, duplicated, or out of GLOBAL/TENANT/CALLER order");
  }
  const keys = dependencies.map((dependency) => stringField(dependency.scope as RecordValue, "scope_key"));
  if (new Set(keys).size !== keys.length) throw invalidRequest("policy_dependencies contain duplicate scopes");
  return dependencies;
}

export function compilePolicyBundle(payload: unknown): PolicyMaterial {
  if (!isRecord(payload)) throw invalidRequest("PolicyBundle compile input must be an object");
  const required = [
    "schema", "contract_version", "bundle_id", "scope", "policy_revision", "created_at",
    "not_before", "valid_until", "max_stale_ms", "rbac_compiler_owner", "rbac_compiler_version",
    "rbac_compiler_revision", "fragments", "policy_dependencies", "rbac_inputs",
    "input_windows", "manifest_actions", "resource_attribute_types", "resource_attribute_type_map",
    "content_signatures",
  ];
  const allowed = new Set(required);
  if (required.some((field) => !Object.hasOwn(payload, field))
    || Object.keys(payload).some((field) => !allowed.has(field))) {
    throw invalidRequest("PolicyBundle compile input is not closed");
  }
  if (payload.schema !== "omni.foundation.policy-compile-input.v1" || payload.contract_version !== "1.0") {
    throw invalidRequest("PolicyBundle compile input schema or contract_version is invalid");
  }
  const scope = validatePolicyScope(payload.scope);
  const resourceTypes = policyResourceTypes(payload.resource_attribute_types);
  const attributeTypes = policyAttributeTypes(payload.resource_attribute_type_map);
  if (attributeTypes === undefined) throw invalidRequest("resource_attribute_type_map must be an object");
  const dependencies = validateDependencies(scope, payload.policy_dependencies);
  if (!Array.isArray(payload.fragments)) throw invalidRequest("fragments must be an array");
  const fragments = payload.fragments.map((item) => validateSchema(item, "PolicyFragment"));
  if (fragments.length !== dependencies.length) throw invalidRequest("fragments and dependencies must correspond one-to-one");
  fragments.forEach((fragment, index) => {
    const dependency = dependencies[index]!;
    if (!canonicalEqual(validatePolicyScope(fragment.scope), dependency.scope)
      || fragment.policy_revision !== dependency.revision
      || policyFragmentDigest(fragment) !== dependency.digest) {
      throw new ContractError("integrity_error", "PolicyFragment does not match its dependency");
    }
  });
  if (!Array.isArray(payload.rbac_inputs)) throw invalidRequest("rbac_inputs must be an array");
  const schemaInputs = payload.rbac_inputs.map((item) => validateSchema(item, "PolicyRBACInput"));
  if (!Array.isArray(payload.input_windows) || payload.input_windows.length === 0) {
    throw invalidRequest("input_windows must be a nonempty array");
  }
  const windows = payload.input_windows.map((window) => {
    if (!isRecord(window) || !hasExactKeys(window, ["not_before", "valid_until", "max_stale_ms"])) {
      throw invalidRequest("input_windows entries must be closed time/staleness objects");
    }
    assertTime(window.not_before, "input.not_before");
    assertTime(window.valid_until, "input.valid_until");
    if (timeMs(window.not_before, "input.not_before") >= timeMs(window.valid_until, "input.valid_until")
      || !Number.isInteger(window.max_stale_ms) || (window.max_stale_ms as number) < 0 || (window.max_stale_ms as number) > 300000) {
      throw invalidRequest("an input window is empty or has an invalid stale budget");
    }
    return window;
  });
  const computedNotBefore = sortCanonical(windows.map((item) => item.not_before as string)).at(-1)!;
  const computedValidUntil = sortCanonical(windows.map((item) => item.valid_until as string))[0]!;
  const computedMaxStale = Math.min(...windows.map((item) => item.max_stale_ms as number));
  if (payload.not_before !== computedNotBefore || payload.valid_until !== computedValidUntil
    || (payload.max_stale_ms as number) > computedMaxStale
    || timeMs(computedNotBefore, "computed.not_before") >= timeMs(computedValidUntil, "computed.valid_until")) {
    throw invalidRequest("PolicyBundle time/staleness window is not the input intersection");
  }
  const rules = sortCanonical(fragments.flatMap((fragment) => {
    if (!Array.isArray(fragment.rules)) throw invalidRequest("fragment rules must be an array");
    return fragment.rules.map((rule) => {
      if (!isRecord(rule)) throw invalidRequest("PolicyRule must be an object");
      return structuredClone(rule);
    });
  }));
  const identities = rules.map((rule) => stringField(rule.source_scope as RecordValue, "scope_key") + "\0" + stringField(rule, "rule_id"));
  if (rules.length > 4096 || new Set(identities).size !== rules.length) {
    throw invalidRequest("PolicyBundle rules exceed the limit or contain duplicate source-scope identities");
  }
  const actionInputs = fragments.flatMap((fragment) => {
    if (!Array.isArray(fragment.effective_actions)) throw invalidRequest("fragment effective_actions must be an array");
    return fragment.effective_actions;
  }).map((item) => {
    if (!isRecord(item)) throw invalidRequest("EffectiveActionDescriptor must be an object");
    return item;
  });
  if (!canonicalEqual(resourceTypes, actualPolicyResourceTypes(rules, actionInputs))) {
    throw new ContractError(
      "integrity_error",
      "resource_attribute_types must exactly cover fragment rules and effective action resource types",
    );
  }
  const effectiveActions = mergeEffectiveActions(actionInputs);
  const usedAttributes = resourceAttributeNamesInRulesAndInputs(rules, schemaInputs);
  const declaredAttributes = sortCanonical(Object.keys(attributeTypes));
  if (!canonicalEqual(usedAttributes, declaredAttributes)) {
    throw new ContractError(
      "integrity_error",
      "resource_attribute_type_map must exactly cover statically referenced resource attributes",
    );
  }
  const rbacMaterial = policyRbacInputsMaterial(schemaInputs, attributeTypes);
  const parsedInputs = rbacMaterial.value.inputs;
  if (!Array.isArray(parsedInputs) || parsedInputs.length !== dependencies.length) {
    throw invalidRequest("rbac_inputs must correspond exactly to policy_dependencies");
  }
  assertRbacInputsMatchDependencies(parsedInputs, dependencies, attributeTypes);
  if (!isRecord(payload.manifest_actions)) throw invalidRequest("manifest_actions must map action URNs to Manifest digests");
  for (const [action, digest] of Object.entries(payload.manifest_actions)) {
    if (!action || typeof digest !== "string") throw invalidRequest("manifest_actions must map action URNs to Manifest digests");
  }
  const requiredFeatures = new Set(
    rules.flatMap((rule) => stringArray(rule.required_features, "rule required_features")),
  );
  if (effectiveActions.some((item) => item.effective_category === "CRITICAL_APPROVAL")) {
    requiredFeatures.add("approval-grant-v1");
  }
  requiredFeatures.forEach((feature) => assertFeature(feature));
  const bundle: RecordValue = {
    schema: "omni.foundation.policy-bundle.v1",
    contract_version: "1.0",
    bundle_id: payload.bundle_id,
    scope,
    policy_revision: payload.policy_revision,
    created_at: payload.created_at,
    not_before: payload.not_before,
    valid_until: payload.valid_until,
    max_stale_ms: payload.max_stale_ms,
    default_effect: "DENY",
    rbac_compiler_owner: payload.rbac_compiler_owner,
    rbac_compiler_version: payload.rbac_compiler_version,
    rbac_compiler_revision: payload.rbac_compiler_revision,
    rbac_input_digest: rbacMaterial.digest,
    policy_dependencies: dependencies,
    composition_digest: policyCompositionDigest({
      scope,
      rbacCompilerOwner: stringField(payload, "rbac_compiler_owner"),
      rbacCompilerVersion: stringField(payload, "rbac_compiler_version"),
      rbacCompilerRevision: stringField(payload, "rbac_compiler_revision"),
      policyDependencies: dependencies,
    }),
    rules,
    effective_actions: effectiveActions,
    required_features: sortCanonical([...requiredFeatures]),
    manifest_set_digest: manifestSetDigest(rules, effectiveActions, payload.manifest_actions as Record<string, string>),
    content_signatures: structuredClone(payload.content_signatures),
  };
  const body = Object.fromEntries(Object.entries(bundle).filter(([key]) => key !== "content_signatures"));
  bundle.content_digest = domainDigest("omni.foundation.policy-bundle.v1", body);
  return validatePolicyBundle(bundle, {
    fragments,
    rbacInputs: parsedInputs,
    manifestActions: payload.manifest_actions as Record<string, string>,
    resourceAttributeTypes: attributeTypes,
  });
}

export function validatePolicyBundle(value: unknown, options: ValidatePolicyBundleOptions = {}): PolicyMaterial {
  const bundle = validateSchema(value, "PolicyBundle");
  const resourceAttributeTypes = policyAttributeTypes(options.resourceAttributeTypes);
  const scope = validatePolicyScope(bundle.scope);
  const dependencies = validateDependencies(scope, bundle.policy_dependencies);
  if (bundle.default_effect !== "DENY" || bundle.rbac_compiler_version !== "rbac-to-policy.v1") {
    throw invalidRequest("PolicyBundle defaults or compiler version are invalid");
  }
  assertRevision(bundle.policy_revision, "policy_revision");
  assertRevision(bundle.rbac_compiler_revision, "rbac_compiler_revision");
  for (const field of ["created_at", "not_before", "valid_until"]) assertTime(bundle[field], field);
  if (timeMs(bundle.not_before, "not_before") >= timeMs(bundle.valid_until, "valid_until")) {
    throw invalidRequest("PolicyBundle time window is empty");
  }
  const dependencyByScope = new Map(dependencies.map((item) => [stringField(item.scope as RecordValue, "scope_key"), item]));
  if (!Array.isArray(bundle.rules)) throw invalidRequest("PolicyBundle rules must be an array");
  const normalizedRules = sortCanonical(bundle.rules.map((rawRule) => {
    const rule = validateSchema(rawRule, "PolicyRule");
    const ruleScope = validatePolicyScope(rule.source_scope);
    const dependency = dependencyByScope.get(stringField(ruleScope, "scope_key"));
    if (dependency === undefined) throw new ContractError("integrity_error", "PolicyRule source scope is not a target bundle dependency");
    rule.source_scope = ruleScope;
    assertRevision(rule.rule_revision, "PolicyRule.rule_revision");
    assertRevision(rule.source_revision, "PolicyRule.source_revision");
    if (typeof rule.effect !== "string" || !EFFECTS.has(rule.effect)) throw invalidRequest("PolicyRule effect is unsupported");
    if (rule.rule_origin === "ROLE_BINDING") {
      for (const field of [
        "principal_selector", "source_role_binding_id", "source_role_binding_revision",
        "source_role_definition_revision", "source_permission_id",
      ]) {
        if (rule[field] === null) throw invalidRequest("ROLE_BINDING rule omits source role/binding/permission identity");
      }
      if (rule.source_revision !== rule.source_role_binding_revision || rule.rule_revision !== rule.source_revision) {
        throw invalidRequest("compiled PolicyRule revision fields must equal the RoleBinding revision");
      }
    } else if (rule.rule_origin === "DIRECT") {
      if (["source_role_binding_id", "source_role_binding_revision", "source_role_definition_revision", "source_permission_id"]
        .some((field) => rule[field] !== null)) {
        throw invalidRequest("DIRECT rule cannot carry RoleBinding source identities");
      }
    } else {
      throw invalidRequest("PolicyRule origin is unsupported");
    }
    if (rule.effect === "APPROVAL_REQUIRED") {
      if (rule.approval_template_id === null || rule.approval_template_revision === null) {
        throw invalidRequest("APPROVAL_REQUIRED rule requires a template and revision");
      }
    } else if (rule.approval_template_id !== null || rule.approval_template_revision !== null) {
      throw invalidRequest("non-approval PolicyRule cannot bind an approval template");
    }
    if (rule.conditions !== null) {
      if (!isRecord(rule.conditions)) throw invalidRequest("PolicyRule conditions must be an object or null");
      rule.conditions = validatePolicyExpr(rule.conditions, { resourceAttributeTypes });
    }
    if (rule.data_scope !== null) {
      rule.data_scope = validateDataScope(rule.data_scope, { resourceAttributeTypes });
      if ((rule.data_scope as RecordValue).policy_revision !== dependency.revision) {
        throw invalidRequest("PolicyRule DataScope policy_revision differs from its source fragment");
      }
    }
    if (rule.field_projection !== null) {
      if (!isRecord(rule.field_projection)) throw invalidRequest("PolicyRule field_projection must be an object or null");
      rule.field_projection.fields = sortCanonical(
        stringArray(rule.field_projection.fields, "rule.field_projection.fields"),
      );
    }
    if (rule.not_before !== null && timeMs(rule.not_before, "rule.not_before") < timeMs(bundle.not_before, "bundle.not_before")) {
      throw invalidRequest("PolicyRule starts before its PolicyBundle");
    }
    if (rule.expires_at !== null && timeMs(bundle.valid_until, "bundle.valid_until") < timeMs(rule.expires_at, "rule.expires_at")) {
      throw invalidRequest("PolicyRule expires after its PolicyBundle");
    }
    rule.actions = sortCanonical(stringArray(rule.actions, "rule.actions"));
    rule.resource_types = sortCanonical(stringArray(rule.resource_types, "rule.resource_types"));
    rule.module_ids = sortCanonical(stringArray(rule.module_ids, "rule.module_ids"));
    const statedFeatures = sortCanonical(
      stringArray(rule.required_features, "rule.required_features").map((feature) => assertFeatureSyntax(feature)),
    );
    const derivedFeatures = derivedRuleFeatures(rule);
    if (!canonicalEqual(statedFeatures, sortCanonical([...derivedFeatures]))) {
      throw new ContractError("integrity_error", "PolicyRule required_features does not match its actual semantics");
    }
    rejectUnsupportedFeatures(derivedFeatures);
    rule.required_features = sortCanonical([...derivedFeatures]);
    if (rule.rule_origin === "DIRECT") {
      if (rule.rule_revision !== rule.source_revision) {
        throw invalidRequest("DIRECT rule revision fields differ");
      }
      const directBody = structuredClone(rule);
      delete directBody.source_digest;
      const expectedSource = policySourceDigest({
        scope: ruleScope,
        sourceKind: "DIRECT",
        directRule: directBody,
        resourceAttributeTypes,
      });
      if (rule.source_digest !== expectedSource) {
        throw new ContractError("integrity_error", "DIRECT PolicyRule source_digest mismatch");
      }
    }
    return rule;
  }));
  const identities = normalizedRules.map((rule) => stringField(rule.source_scope as RecordValue, "scope_key") + "\0" + stringField(rule, "rule_id"));
  if (new Set(identities).size !== identities.length) throw invalidRequest("PolicyBundle rule identities are duplicated");
  if (!Array.isArray(bundle.effective_actions)) throw invalidRequest("PolicyBundle effective_actions must be an array");
  const normalizedActions = bundle.effective_actions.map((value) => validateSchema(value, "EffectiveActionDescriptor"));
  for (const descriptor of normalizedActions) {
    const body = Object.fromEntries(Object.entries(descriptor).filter(([key]) => key !== "action_descriptor_digest"));
    if (descriptor.action_descriptor_digest !== domainDigest("omni.foundation.effective-action-descriptor.v1", body)) {
      throw new ContractError("integrity_error", "EffectiveActionDescriptor self digest mismatch");
    }
    if (categoryRank(descriptor.effective_category) < categoryRank(descriptor.declared_category)) {
      throw invalidRequest("EffectiveActionDescriptor lowers declared risk");
    }
    if (descriptor.effective_category === "CRITICAL_APPROVAL") {
      for (const field of [
        "approval_template_id", "approval_template_revision", "oa_capability",
        "approval_request_action", "approval_request_field_projection",
      ]) {
        if (descriptor[field] === null) throw invalidRequest("CRITICAL_APPROVAL descriptor lacks an approval binding");
      }
    }
  }
  const sortedActions = sortCanonical(normalizedActions);
  const actionIds = sortedActions.map((item) => stringField(item, "action"));
  if (new Set(actionIds).size !== actionIds.length) throw invalidRequest("PolicyBundle effective_actions contain duplicate actions");
  const descriptors = new Set(actionIds);
  for (const rule of normalizedRules) {
    for (const action of stringArray(rule.actions, "rule.actions")) {
      if (!descriptors.has(action)) throw invalidRequest("PolicyRule action has no EffectiveActionDescriptor");
    }
  }
  const expectedFeatureSet = new Set(
    normalizedRules.flatMap((rule) => stringArray(rule.required_features, "rule.required_features")),
  );
  if (sortedActions.some((item) => item.effective_category === "CRITICAL_APPROVAL")) {
    expectedFeatureSet.add("approval-grant-v1");
  }
  const expectedFeatures = sortCanonical([...expectedFeatureSet]);
  const actualFeatures = sortCanonical(stringArray(bundle.required_features, "PolicyBundle required_features"));
  if (canonicalHex(actualFeatures) !== canonicalHex(expectedFeatures)) {
    throw new ContractError("integrity_error", "PolicyBundle required_features differs from the rule union");
  }
  bundle.rules = normalizedRules;
  bundle.effective_actions = sortedActions;
  bundle.required_features = expectedFeatures;
  const composition = policyCompositionDigest({
    scope,
    rbacCompilerOwner: stringField(bundle, "rbac_compiler_owner"),
    rbacCompilerVersion: stringField(bundle, "rbac_compiler_version"),
    rbacCompilerRevision: stringField(bundle, "rbac_compiler_revision"),
    policyDependencies: dependencies,
  });
  if (bundle.composition_digest !== composition) throw new ContractError("integrity_error", "PolicyBundle composition_digest mismatch");
  const body = Object.fromEntries(Object.entries(bundle).filter(([key]) => key !== "content_digest" && key !== "content_signatures"));
  if (bundle.content_digest !== domainDigest("omni.foundation.policy-bundle.v1", body)) {
    throw new ContractError("integrity_error", "PolicyBundle content_digest mismatch");
  }
  if (options.fragments !== undefined) {
    if (options.fragments.length !== dependencies.length) throw invalidRequest("fragments and dependencies must correspond one-to-one");
    options.fragments.forEach((value, index) => {
      const fragment = validateSchema(value, "PolicyFragment");
      const dependency = dependencies[index]!;
      const fromBundle = normalizedRules.filter((rule) => canonicalEqual(rule.source_scope, dependency.scope));
      const fragmentRules = arrayValue(fragment.rules, "fragment.rules");
      if (!canonicalEqual(validatePolicyScope(fragment.scope), dependency.scope)
        || fragment.policy_revision !== dependency.revision
        || policyFragmentDigest(fragment) !== dependency.digest
        || !canonicalEqual(sortCanonical(fragmentRules), sortCanonical(fromBundle))) {
        throw new ContractError("integrity_error", "PolicyFragment does not match its dependency or bundle rules");
      }
    });
  }
  if (options.rbacInputs !== undefined) {
    const rbacMaterial = policyRbacInputsMaterial(options.rbacInputs, resourceAttributeTypes);
    const inputs = rbacMaterial.value.inputs;
    if (!Array.isArray(inputs)) throw invalidRequest("PolicyRBACInputs inputs must be an array");
    assertRbacInputsMatchDependencies(inputs, dependencies, resourceAttributeTypes);
    if (bundle.rbac_input_digest !== rbacMaterial.digest) {
      throw new ContractError("integrity_error", "PolicyBundle rbac_input_digest mismatch");
    }
    if (options.fragments !== undefined) {
      for (const dependency of dependencies) {
        const scopeKey = stringField(dependency.scope as RecordValue, "scope_key");
        const input = inputs.find((item) => stringField(validatePolicyScope(item.scope), "scope_key") === scopeKey);
        const fragment = options.fragments.find((item) => {
          if (!isRecord(item)) throw invalidRequest("PolicyFragment must be an object");
          return stringField(validatePolicyScope(item.scope), "scope_key") === scopeKey;
        });
        if (input === undefined || fragment === undefined) {
          throw new ContractError("integrity_error", "RBAC recompile inputs are incomplete");
        }
        const parsedFragment = validateSchema(fragment, "PolicyFragment");
        const compiled = compilePolicyFragment({
          scope: validatePolicyScope(input.scope),
          policyRevision: stringField(dependency, "revision"),
          roleDefinitions: arrayValue(input.role_definitions, "role_definitions"),
          roleBindings: arrayValue(input.role_bindings, "role_bindings"),
          effectiveActions: arrayValue(parsedFragment.effective_actions, "effective_actions"),
          effectiveNow: stringField(bundle, "created_at"),
          resourceAttributeTypes,
        }).value.rules;
        const compiledRules = arrayValue(compiled, "compiled rules");
        const actualRoleRules = arrayValue(parsedFragment.rules, "fragment.rules")
          .filter((item) => isRecord(item) && item.rule_origin === "ROLE_BINDING");
        if (!canonicalEqual(sortCanonical(compiledRules), sortCanonical(actualRoleRules))) {
          throw new ContractError("integrity_error", "PolicyBundle RBAC rules do not match a deterministic recompile");
        }
      }
    }
  }
  if (bundle.manifest_set_digest !== manifestSetDigest(normalizedRules, sortedActions, options.manifestActions)) {
    throw new ContractError("integrity_error", "PolicyBundle manifest_set_digest mismatch");
  }
  const contentDigest = stringField(bundle, "content_digest");
  return { value: bundle, canonical: canonicalize(bundle), digest: contentDigest };
}

function selectorMatches(selector: unknown, environment: Readonly<Record<string, unknown>>, effectiveNow: string): boolean {
  if (selector === null) return true;
  if (!isRecord(selector) || typeof selector.kind !== "string") return false;
  const actor = environment.actor;
  if (!isRecord(actor)) return false;
  if (selector.kind === "PRINCIPAL_DIGEST") {
    const principal = environment.principal;
    return isRecord(principal) && principal.principal_digest === selector.value;
  }
  if (selector.kind === "USER_ID") return actor.user_id === selector.value;
  if (selector.kind === "MEMBERSHIP_ID") return actor.membership_id === selector.value && actor.membership_active === true;
  if (selector.kind === "ORG_UNIT_ID") {
    try {
      const units = actor.org_unit_ids;
      const orgUnit = environment.org_unit;
      const tenant = environment.tenant;
      return actor.membership_active === true && Array.isArray(units) && units.includes(selector.value)
        && isRecord(orgUnit) && orgUnit.org_unit_id === selector.value
        && orgUnit.state === "ACTIVE" && typeof orgUnit.tenant_id === "string"
        && isRecord(tenant) && orgUnit.tenant_id === tenant.tenant_id
        && typeof orgUnit.not_before === "string" && typeof orgUnit.expires_at === "string"
        && timeMs(orgUnit.not_before, "org_unit.not_before") <= timeMs(effectiveNow, "effective_now")
        && timeMs(effectiveNow, "effective_now") < timeMs(orgUnit.expires_at, "org_unit.expires_at");
    } catch (error) {
      if (error instanceof ContractError) return false;
      throw error;
    }
  }
  return false;
}

function intersectProjections(rules: readonly RecordValue[]): RecordValue | null {
  const projections = rules.flatMap((rule) => rule.field_projection === null ? [] : [rule.field_projection]);
  if (projections.length === 0) return null;
  if (projections.some((item) => !isRecord(item))) throw invalidRequest("field projection must be an object");
  const values = projections.map((item) => new Set(stringArray((item as RecordValue).fields, "field projection")));
  const fields = sortCanonical([...values[0]!].filter((field) => values.every((value) => value.has(field))));
  return { fields };
}

function scopeMismatchError(
  scope: RecordValue,
  environment: Readonly<Record<string, unknown>>,
): string | null {
  if (scope.scope_type === "GLOBAL") return null;
  const tenant = environment.tenant;
  if (!isRecord(tenant)) return "attribute value is missing: TENANT.tenant_id";
  if (typeof scope.tenant_id !== "string" || tenant.tenant_id !== scope.tenant_id) {
    return "policy environment scope mismatch";
  }
  if (scope.scope_type === "TENANT") return null;
  const caller = environment.caller;
  if (scope.scope_type !== "CALLER" || typeof scope.caller_id !== "string"
    || !isRecord(caller) || caller.caller_id !== scope.caller_id) {
    return "policy environment scope mismatch";
  }
  return null;
}

export function evaluatePolicyBundle(
  value: unknown,
  options: EvaluatePolicyBundleOptions,
): PolicyDecision {
  const bundle = validatePolicyBundle(value, { resourceAttributeTypes: options.resourceAttributeTypes }).value;
  const now = timeMs(options.effectiveNow, "effectiveNow");
  if (now < timeMs(bundle.not_before, "not_before") || now >= timeMs(bundle.valid_until, "valid_until")) {
    throw contractInvalid("PolicyBundle is outside its validity window", "snapshot_stale");
  }
  const request = options.environment.request;
  if (!isRecord(request) || typeof request.action !== "string" || typeof request.resource_type !== "string") {
    throw invalidRequest("policy environment request must carry action and resource_type");
  }
  const actions = bundle.effective_actions;
  if (!Array.isArray(actions)) throw invalidRequest("PolicyBundle effective_actions must be an array");
  const descriptor = actions.filter(isRecord).find((item) => item.action === request.action) ?? null;
  let applicable: RecordValue[] = [];
  let decision: PolicyDecision["decision"];
  let error: string | null = null;
  if (descriptor === null) {
    decision = "DENY";
    error = "no EffectiveActionDescriptor";
  } else if (scopeMismatchError(validatePolicyScope(bundle.scope), options.environment) !== null) {
    decision = "DENY";
    error = scopeMismatchError(validatePolicyScope(bundle.scope), options.environment);
  } else {
    if (descriptor.resource_type !== request.resource_type) {
      throw invalidRequest("policy request resource_type differs from EffectiveActionDescriptor");
    }
    const scopedEnvironment = { ...options.environment, effective_now: options.effectiveNow };
    const rules = bundle.rules;
    if (!Array.isArray(rules)) throw invalidRequest("PolicyBundle rules must be an array");
    const matches = rules.filter(isRecord).filter((rule) => {
      if (!stringArray(rule.actions, "rule actions").includes(request.action as string)
        || !stringArray(rule.resource_types, "rule resource_types").includes(request.resource_type as string)
        || !selectorMatches(rule.principal_selector, scopedEnvironment, options.effectiveNow)) return false;
      if (rule.not_before !== null && now < timeMs(rule.not_before, "rule.not_before")) return false;
      if (rule.expires_at !== null && now >= timeMs(rule.expires_at, "rule.expires_at")) return false;
      return true;
    });
    for (const rule of matches) {
      try {
        if (rule.conditions !== null && (
          !isRecord(rule.conditions)
          || !evaluatePolicyExpr(rule.conditions, scopedEnvironment, {
            resourceAttributeTypes: options.resourceAttributeTypes,
            maxInstructions: options.maxInstructions,
            maxDurationMs: options.maxDurationMs,
          })
        )) continue;
        applicable.push(rule);
      } catch (caught) {
        if (!(caught instanceof ContractError)) throw caught;
        error = caught.message;
        break;
      }
    }
    if (error !== null || applicable.some((rule) => rule.effect === "DENY")) {
      decision = "DENY";
    } else if (applicable.some((rule) => rule.effect === "APPROVAL_REQUIRED")
      || (applicable.length > 0 && descriptor.effective_category === "CRITICAL_APPROVAL")) {
      decision = "APPROVAL_REQUIRED";
    } else if (applicable.length > 0 && applicable.every((rule) => rule.effect === "ALLOW")) {
      decision = "ALLOW";
    } else {
      decision = "DENY";
    }
  }
  const matchedRuleIds = sortCanonical([...new Set(applicable.map((rule) => stringField(rule, "rule_id")))]);
  const output: RecordValue = {
    decision,
    policy_revision: bundle.policy_revision,
    content_digest: bundle.content_digest,
    composition_digest: bundle.composition_digest,
    effective_category: descriptor === null ? null : descriptor.effective_category,
    approval_required: decision === "APPROVAL_REQUIRED",
    matched_rule_ids: matchedRuleIds,
    data_scopes: applicable.flatMap((rule) => rule.data_scope === null ? [] : [structuredClone(rule.data_scope)]),
    field_projection: decision === "ALLOW" || decision === "APPROVAL_REQUIRED" ? intersectProjections(applicable) : null,
    error,
  };
  return {
    decision,
    output,
    canonical: canonicalize(output),
    digest: domainDigest(catalogDomain("policy_decision_digest_domain"), output),
    matchedRuleIds,
    error,
  };
}

export function validatePolicyHead(value: unknown, options: ValidatePolicyHeadOptions = {}): PolicyMaterial {
  const head = validateSchema(value, "PolicyHead");
  const scope = validatePolicyScope(head.scope);
  const dependencies = validateDependencies(scope, head.policy_dependencies);
  assertRevision(head.head_revision, "head_revision");
  assertRevision(head.policy_revision, "policy_revision");
  assertRevision(head.rbac_compiler_revision, "rbac_compiler_revision");
  if (head.rbac_compiler_version !== "rbac-to-policy.v1") {
    throw invalidRequest("rbac_compiler_version must equal rbac-to-policy.v1");
  }
  assertTime(head.updated_at, "updated_at");
  if (typeof head.revocation_cursor !== "string" || !REVOCATION_CURSOR.test(head.revocation_cursor)
    || !head.revocation_cursor.startsWith("rev:" + stringField(scope, "scope_key") + ":")) {
    throw invalidRequest("PolicyHead revocation_cursor does not bind its scope");
  }
  const body = Object.fromEntries(Object.entries(head).filter(([key]) => key !== "head_digest" && key !== "head_signatures"));
  if (head.head_digest !== domainDigest("omni.foundation.policy-head.v1", body)) {
    throw new ContractError("integrity_error", "PolicyHead head_digest mismatch");
  }
  if (head.composition_digest !== policyCompositionDigest({
    scope,
    rbacCompilerOwner: stringField(head, "rbac_compiler_owner"),
    rbacCompilerVersion: stringField(head, "rbac_compiler_version"),
    rbacCompilerRevision: stringField(head, "rbac_compiler_revision"),
    policyDependencies: dependencies,
  })) {
    throw new ContractError("integrity_error", "PolicyHead composition_digest mismatch");
  }
  const fields = [
    "scope", "policy_revision", "content_digest", "rbac_compiler_owner", "rbac_compiler_version",
    "rbac_compiler_revision", "composition_digest", "policy_dependencies",
  ];
  if (options.bundle !== undefined) {
    const bundle = validatePolicyBundle(options.bundle).value;
    for (const field of fields) {
      if (!canonicalEqual(head[field], bundle[field])) throw new ContractError("integrity_error", "PolicyHead " + field + " differs from its PolicyBundle");
    }
  }
  if (options.checkpoint !== undefined) {
    for (const field of fields) {
      if (!canonicalEqual(options.checkpoint[field], head[field])) {
        throw new ContractError("integrity_error", "recovery checkpoint " + field + " differs from PolicyHead");
      }
    }
  }
  if (options.previous !== undefined) {
    const prior = validatePolicyHead(options.previous).value;
    if (!canonicalEqual(head.scope, prior.scope)) throw contractInvalid("PolicyHead scope changed", "revision_conflict");
    if (BigInt(stringField(head, "head_revision")) !== BigInt(stringField(prior, "head_revision")) + 1n) {
      throw contractInvalid("PolicyHead revision must advance by exactly one", "revision_conflict");
    }
    if (BigInt(stringField(head, "policy_revision")) < BigInt(stringField(prior, "policy_revision"))) {
      throw contractInvalid("PolicyHead policy_revision moved backwards", "revision_conflict");
    }
    if (head.rbac_compiler_owner !== prior.rbac_compiler_owner
      || head.rbac_compiler_version !== prior.rbac_compiler_version
      || BigInt(stringField(head, "rbac_compiler_revision"))
        < BigInt(stringField(prior, "rbac_compiler_revision"))) {
      throw contractInvalid("PolicyHead compiler identity was replaced or downgraded", "revision_conflict");
    }
    const priorDependencies = new Map(
      validateDependencies(prior.scope as RecordValue, prior.policy_dependencies)
        .map((item) => [stringField(item.scope as RecordValue, "scope_key"), item]),
    );
    for (const dependency of dependencies) {
      const previousDependency = priorDependencies.get(stringField(dependency.scope as RecordValue, "scope_key"));
      if (previousDependency === undefined
        || BigInt(stringField(dependency, "revision")) < BigInt(stringField(previousDependency, "revision"))) {
        throw contractInvalid("PolicyHead dependency set or revision moved backwards", "revision_conflict");
      }
    }
    if (timeMs(head.updated_at, "updated_at") < timeMs(prior.updated_at, "prior.updated_at")) {
      throw contractInvalid("PolicyHead updated_at moved backwards", "revision_conflict");
    }
    if (head.policy_revision === prior.policy_revision) {
      for (const field of [
        "content_digest", "composition_digest", "policy_dependencies", "rbac_compiler_owner",
        "rbac_compiler_version", "rbac_compiler_revision",
      ]) {
        if (!canonicalEqual(head[field], prior[field])) {
          throw contractInvalid("same policy_revision changed " + field, "revision_conflict");
        }
      }
    } else if (head.content_digest === prior.content_digest) {
      throw contractInvalid("advanced policy_revision retained the previous content_digest", "revision_conflict");
    }
    const current = REVOCATION_CURSOR.exec(stringField(head, "revocation_cursor"));
    const previous = REVOCATION_CURSOR.exec(stringField(prior, "revocation_cursor"));
    if (current === null || previous === null || BigInt(current[1]!) < BigInt(previous[1]!)) {
      throw contractInvalid("PolicyHead revocation_cursor moved backwards", "revision_conflict");
    }
  }
  return {
    value: head,
    canonical: canonicalize(head),
    digest: stringField(head, "head_digest"),
  };
}

export function validateDelegationConstraints(
  resourceConstraints: unknown,
  dataScope: unknown,
  dataScopeDigestValue: unknown,
  options: DelegationConstraintOptions = {},
): readonly [RecordValue | null, RecordValue | null] {
  const constraints = resourceConstraints === null || resourceConstraints === undefined
    ? null
    : validatePolicyExpr(resourceConstraints, {
      resourceAttributeTypes: options.resourceAttributeTypes,
      enforceCanonical: true,
    });
  const scope = dataScope === null || dataScope === undefined
    ? null
    : validateDataScope(dataScope, { resourceAttributeTypes: options.resourceAttributeTypes });
  if ((scope === null) !== (dataScopeDigestValue === null || dataScopeDigestValue === undefined)) {
    throw invalidRequest("data_scope and data_scope_digest must be null together");
  }
  if (scope !== null && dataScopeDigestValue !== scope.scope_digest) {
    throw new ContractError("integrity_error", "data_scope_digest differs from the embedded DataScope");
  }
  if (options.parentResourceConstraints !== null && options.parentResourceConstraints !== undefined) {
    if (constraints === null || !isRecord(options.parentResourceConstraints)
      || !expressionContainsParent(
        validatePolicyExpr(options.parentResourceConstraints, {
          resourceAttributeTypes: options.resourceAttributeTypes,
        }),
        constraints,
      )) {
      throw contractInvalid("DelegationGrant cannot expand parent resource_constraints", "forbidden");
    }
  }
  if (options.parentDataScope !== null && options.parentDataScope !== undefined) {
    if (scope === null) throw contractInvalid("DelegationGrant cannot remove parent DataScope", "forbidden");
    attenuateDataScope(options.parentDataScope, scope, options.resourceAttributeTypes);
  }
  return [constraints, scope] as const;
}

export function validateAuthorizationDataScope(value: unknown, options: AuthorizationDataScopeValidation): PolicyMaterial {
  const scope = validateSchema(value, "AuthorizationScope");
  const effective = validateSchema(options.effectiveAction, "EffectiveActionDescriptor");
  const effectiveBody = Object.fromEntries(Object.entries(effective).filter(([key]) => key !== "action_descriptor_digest"));
  if (effective.action_descriptor_digest !== domainDigest("omni.foundation.effective-action-descriptor.v1", effectiveBody)) {
    throw new ContractError("integrity_error", "EffectiveActionDescriptor self digest mismatch");
  }
  const descriptor = validateSchema(options.resourceDescriptor, "ResourceDescriptor");
  if (scope.action !== effective.action || !isRecord(scope.resource)) {
    throw invalidRequest("AuthorizationScope action differs from effective action");
  }
  if (scope.resource.resource_type !== effective.resource_type || scope.resource.resource_type !== descriptor.resource_type) {
    throw invalidRequest("AuthorizationScope resource_type differs from effective action or ResourceDescriptor");
  }
  if (!isRecord(scope.resource.selector)) throw invalidRequest("AuthorizationScope selector must be an object");
  const selector = scope.resource.selector;
  const expectedInstance = options.expectedResourceInstanceDigest ?? null;
  if (selector.kind === "COLLECTION") {
    if (selector.resource_instance_digest !== null) throw invalidRequest("COLLECTION selector must have a null instance digest");
    if (expectedInstance !== null) throw contractInvalid("COLLECTION scope cannot replace the actual instance", "context_mismatch");
  } else {
    if (selector.resource_instance_digest === null || expectedInstance === null) {
      throw invalidRequest("INSTANCE selector requires independently derived instance facts");
    }
    assertDigest(expectedInstance, "expectedResourceInstanceDigest");
    if (selector.resource_instance_digest !== expectedInstance) {
      throw contractInvalid("resource instance digest does not match the actual resource", "context_mismatch");
    }
    if (!Array.isArray(descriptor.data_scope_features) || !descriptor.data_scope_features.includes("resource-instance-digest-v1")) {
      throw invalidRequest("INSTANCE selector requires resource-instance-digest-v1");
    }
  }
  const attributeTypes = resourceDescriptorTypes(descriptor);
  if (scope.data_scope === null) {
    if (scope.data_scope_digest !== null) throw new ContractError("integrity_error", "null DataScope requires a null data_scope_digest");
  } else {
    const parsedScope = validateDataScope(scope.data_scope, { resourceAttributeTypes: attributeTypes });
    if (parsedScope.resource_type !== scope.resource.resource_type) {
      throw invalidRequest("AuthorizationScope DataScope targets another resource type");
    }
    if (scope.data_scope_digest !== parsedScope.scope_digest) {
      throw new ContractError("integrity_error", "AuthorizationScope data_scope_digest mismatch");
    }
    if (options.policyRevision !== undefined && parsedScope.policy_revision !== options.policyRevision) {
      throw invalidRequest("AuthorizationScope DataScope policy_revision mismatch");
    }
    scope.data_scope = parsedScope;
  }
  const declaredFields = options.declaredFields;
  if (!Array.isArray(declaredFields) || declaredFields.some((field) => typeof field !== "string" || !/^[a-z][a-z0-9_]{0,63}$/.test(field))) {
    throw invalidRequest("declared fields contain an invalid field name");
  }
  if (scope.field_projection !== null) {
    if (!isRecord(scope.field_projection) || !Array.isArray(scope.field_projection.fields)
      || scope.field_projection.fields.some((field) => typeof field !== "string" || !declaredFields.includes(field))) {
      throw invalidRequest("AuthorizationScope projects an undeclared field");
    }
    const normalizedProjection = { fields: sortCanonical(scope.field_projection.fields as string[]) };
    if (scope.field_projection_digest !== domainDigest("omni.foundation.field-projection.v1", normalizedProjection)) {
      throw new ContractError("integrity_error", "field_projection_digest does not match the projection");
    }
    scope.field_projection = normalizedProjection;
  } else if (scope.field_projection_digest !== null) {
    throw invalidRequest("null field projection requires a null digest");
  }
  if (categoryRank(scope.effective_freshness_class) < categoryRank(effective.effective_category)) {
    throw invalidRequest("AuthorizationScope lowers the effective freshness class");
  }
  if (effective.effective_category === "CRITICAL_APPROVAL" && scope.approval_required !== true) {
    throw invalidRequest("CRITICAL_APPROVAL scope must require approval");
  }
  assertTime(scope.not_after, "authorization_scope.not_after");
  for (const field of ["operation_digest", "request_payload_digest", "resource_attribute_digest"]) {
    assertDigest(scope[field], field);
  }
  if (scope.parent_scope_digest !== null) assertDigest(scope.parent_scope_digest, "parent_scope_digest");
  return {
    value: scope,
    canonical: canonicalize(scope),
    digest: domainDigest(catalogDomain("authorization_scope_digest_domain"), scope),
  };
}

function resourceDescriptorTypes(descriptor: RecordValue): Record<string, PolicyValueType> {
  if (!Array.isArray(descriptor.attributes)) throw invalidRequest("ResourceDescriptor attributes must be an array");
  const result: Record<string, PolicyValueType> = {};
  for (const attribute of descriptor.attributes) {
    if (!isRecord(attribute) || typeof attribute.name !== "string" || typeof attribute.type !== "string") {
      throw invalidRequest("ResourceDescriptor attribute is incomplete");
    }
    const type = attribute.type as PolicyValueType;
    if (!POLICY_VALUE_TYPES.has(type)) throw invalidRequest("resource attribute has an unsupported declared type");
    const previous = result[attribute.name];
    if (previous !== undefined && previous !== type) throw invalidRequest("resource attribute is declared with conflicting types");
    result[attribute.name] = type;
  }
  return result;
}

function contractInvalid(message: string, errorCode: "forbidden" | "integrity_error" | "revision_conflict" | "snapshot_stale" | "context_mismatch"): ContractError {
  return new ContractError(errorCode, message);
}

function stringField(value: RecordValue, field: string): string {
  const item = value[field];
  if (typeof item !== "string") throw invalidRequest(field + " must be a string");
  return item;
}
