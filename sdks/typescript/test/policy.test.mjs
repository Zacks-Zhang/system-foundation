import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import test, { beforeEach } from "node:test";

import { Ajv2020 } from "ajv/dist/2020.js";
import addFormatsModule from "ajv-formats";

import {
  canonicalize,
  ContractError,
  executePolicyOperation,
} from "../dist/index.js";
import * as packageRoot from "../dist/index.js";
import {
  generatedCatalog,
  policyOperationRequestSchema,
  policyOperationResultSchema,
} from "../dist/_generated/index.js";
import { parseJson, topLevelOperationIdentity } from "../dist/raw.js";
import { executePolicyOperationWithRuntimeFault } from "../dist/test-only-policy-fault.js";
import { createPolicyOperationDispatcher } from "../dist/policy.js";

// Semantic tests should not depend on host scheduler latency. Explicit deadline tests
// below still replace this frozen clock with their controlled clock sequences.
beforeEach((context) => {
  context.mock.method(performance, "now", () => 0);
});

const effects = [
  "business_write",
  "grant_consumption",
  "permit_issuance",
  "success_audit",
  "external_send",
];
const STAGE = "S05-06";
const stageOperations = generatedCatalog.policy_operation_registry.stage_allowlists[STAGE];
const policyVectors = JSON.parse(readFileSync(new URL("../../../contract/generated/vectors/policy.json", import.meta.url), "utf8"));

const ajv = new Ajv2020({ allErrors: true, ownProperties: true, strict: true, validateFormats: true });
const addFormats = addFormatsModule.default;
addFormats(ajv);
for (const keyword of [
  "x-bounded-map",
  "x-contract-version",
  "x-deduplicate-before-digest",
  "x-revision-max",
  "x-source-id",
  "x-unordered",
]) ajv.addKeyword({ keyword, code: () => undefined });
const validateRequest = ajv.compile(policyOperationRequestSchema);
const validateResult = ajv.compile(policyOperationResultSchema);

test("retired x-catalog-digest schema annotation fails closed", () => {
  const schema = structuredClone(policyOperationRequestSchema);
  delete schema.$id;
  schema["x-catalog-digest"] = "sha256:" + "0".repeat(64);
  assert.throws(
    () => ajv.compile(schema),
    /unknown keyword: "x-catalog-digest"/,
  );
});

function bytes(value) {
  return Buffer.from(typeof value === "string" ? value : JSON.stringify(value));
}

function execute(value) {
  return executePolicyOperation(bytes(value));
}

function domainDigest(domain, value) {
  return `sha256:${createHash("sha256")
    .update(`${domain}\u0000`)
    .update(Buffer.from(canonicalize(value)))
    .digest("hex")}`;
}

function canonicalSha256(result) {
  return createHash("sha256").update(Buffer.from(result.canonical_hex, "hex")).digest("hex");
}

function sealedDataScope(scope) {
  const body = structuredClone(scope);
  delete body.scope_digest;
  return { ...scope, scope_digest: domainDigest("omni.foundation.data-scope.v1", body) };
}

function tenantScope() {
  return sealedDataScope({
    attribute_schema_digest: `sha256:${"0".repeat(64)}`,
    expression: {
      op: "EQ",
      args: [
        { kind: "ATTR", source: "TENANT", name: "tenant_id" },
        { kind: "LITERAL", type: "STRING", value: "acme" },
      ],
    },
    policy_revision: "1",
    required_features: [],
    resource_type: "urn:omni:resource:acme.report:report",
    scope_id: "tenant-only",
  });
}

function ownerScope() {
  return sealedDataScope({
    attribute_schema_digest: `sha256:${"1".repeat(64)}`,
    expression: {
      op: "EQ",
      args: [
        { kind: "ATTR", source: "RESOURCE_ATTRIBUTE", name: "owner_id" },
        { kind: "LITERAL", type: "STRING", value: "u1" },
      ],
    },
    policy_revision: "1",
    required_features: ["resource-attributes-v1"],
    resource_type: "urn:omni:resource:acme.report:report",
    scope_id: "owner-scope",
  });
}

function dataScopeValidate(scope = tenantScope(), resourceAttributeTypeMap = {}) {
  return { operation: "data_scope_validate", value: scope, resource_attribute_type_map: resourceAttributeTypeMap };
}

function compileRequest() {
  return {
    operation: "data_scope_compile",
    value: ownerScope(),
    field_mapping: { digest: `sha256:${"1".repeat(64)}`, fields: { owner_id: "STRING" } },
    resource_attribute_types: { owner_id: "STRING" },
    available_features: ["resource-attributes-v1"],
    expected_resource_type: "urn:omni:resource:acme.report:report",
    expected_policy_revision: "1",
    operations: ["list", "count", "get"],
  };
}

function assertRejected(result, operation, errorCode) {
  assert.equal(result.operation, operation);
  assert.equal(result.accepted, false);
  assert.equal(result.error_code, errorCode);
  assert.equal(result.canonical_hex, null);
  assert.equal(result.digest, null);
  assert.equal(result.value, null);
  assert.equal(result.proof_kind, null);
  assert.equal(result.provenance_proof, null);
  assert.equal(result.decision, null);
  assert.deepEqual(result.matched_rule_ids, []);
  assert.deepEqual(result.suppressed_effects, effects);
  assert.equal(Object.hasOwn(result, "side_effects"), false);
  assert.equal(validateResult(result), true, JSON.stringify(validateResult.errors));
}

test("public request and result schemas cover an exact eighteen-operation stage allowlist", () => {
  // Every stage up to the current one contributes its operations; the current
  // stage is the last implemented one, so the cumulative set is complete.
  const implementedStages = ["S05-02", "S05-03", "S05-04", "S05-05", STAGE];
  const fromInventory = generatedCatalog.policy_operation_inventory
    .filter((entry) => implementedStages.includes(entry.implemented_in_stage))
    .map((entry) => entry.operation)
    .sort();
  assert.equal(stageOperations.length, 18);
  assert.deepEqual(stageOperations, fromInventory);
  assert.deepEqual(
    generatedCatalog.policy_operation_registry.stage_allowlists["S05-02"].every((operation) => stageOperations.includes(operation)),
    true,
  );
  assert.equal(generatedCatalog.policy_operation_inventory.length, 18);
  assert.equal(policyOperationRequestSchema.oneOf.length, 18);
  // The result root carries exactly one result-side sentinel after the 18 operation branches.
  assert.equal(policyOperationResultSchema.oneOf.length, 19);
  assert.deepEqual(policyOperationResultSchema.oneOf.at(-1), { $ref: "#/$defs/UnknownResult" });
  const sentinel = policyOperationResultSchema.$defs.UnknownResult;
  assert.equal(sentinel.type, "object");
  assert.equal(sentinel.additionalProperties, false);
  assert.deepEqual([...sentinel.required].sort(), [
    "accepted", "canonical_hex", "decision", "digest", "error_code", "matched_rule_ids",
    "operation", "proof_kind", "provenance_proof", "suppressed_effects", "value",
  ]);
  assert.equal(sentinel.properties.operation.const, "unknown");
  assert.equal(sentinel.properties.accepted.const, false);
  assert.equal(sentinel.properties.error_code.const, "invalid_request");
  assert.equal(sentinel.properties.matched_rule_ids.maxItems, 0);
  for (const field of ["canonical_hex", "digest", "value", "proof_kind", "provenance_proof", "decision"]) {
    assert.deepEqual(sentinel.properties[field], { type: "null" }, field);
  }
  assert.equal(sentinel.properties.suppressed_effects.minItems, 5);
  assert.equal(sentinel.properties.suppressed_effects.maxItems, 5);
  assert.equal(sentinel.properties.suppressed_effects.uniqueItems, true);
  assert.deepEqual([...sentinel.properties.suppressed_effects.items.enum], effects);
  // The sentinel is never a request branch or a routable operation.
  assert.equal(JSON.stringify(policyOperationRequestSchema).includes('"unknown"'), false);
  assert.equal(generatedCatalog.policy_operation_inventory.some((entry) => entry.operation === "unknown"), false);
  assert.equal(stageOperations.includes("unknown"), false);
});

test("package root exposes the raw-byte dispatcher but no operation helpers", () => {
  assert.equal(typeof packageRoot.executePolicyOperation, "function");
  for (const forbidden of [
    "runPolicyOperation",
    "validatePolicyScope",
    "validatePolicyExpr",
    "validateHookExpression",
    "validateDataScope",
    "dataScopeDigest",
    "compileDataScope",
    "policySourceDigest",
    "policyCompositionDigest",
    "policyRbacInputsDigest",
    "policyRbacCompile",
    "policyFragmentDigest",
    "policyBundleCompile",
    "policyBundleSelfValidate",
    "policyBundleProvenanceValidate",
    "authorizationDataScopeValidate",
    "delegationConstraintsValidate",
    "policyDecision",
    "policyHeadValidate",
  ]) assert.equal(Object.hasOwn(packageRoot, forbidden), false, forbidden);
  assert.throws(() => executePolicyOperation({"not": "bytes"}), TypeError);
});

test("policy_scope_validate enforces structured scope and returns a closed rejection", () => {
  const request = {
    operation: "policy_scope_validate",
    value: { scope_type: "CALLER", tenant_id: "acme", caller_id: "portal", scope_key: "caller:acme:portal" },
  };
  assert.equal(validateRequest(request), true);
  const accepted = execute(request);
  assert.equal(accepted.accepted, true);
  assert.equal(accepted.error_code, null);
  assert.equal(Buffer.from(accepted.canonical_hex, "hex").toString(), Buffer.from(canonicalize(request.value)).toString());
  assert.deepEqual(accepted.suppressed_effects, []);
  assert.equal(validateResult(accepted), true);

  const rejected = execute({ ...request, value: { ...request.value, scope_key: "caller:other:portal" } });
  assertRejected(rejected, "policy_scope_validate", "invalid_request");
});

test("policy_expr_validate enforces types, caller ordering and local limits", (context) => {
  // Static limits only: hold the monotonic clock still so CPU load cannot trip the
  // 10 ms local deadline (deadline behaviour has its own controlled-clock tests).
  context.mock.method(performance, "now", () => 0);
  const eq = {
    op: "EQ",
    args: [
      { kind: "ATTR", source: "TENANT", name: "tenant_id" },
      { kind: "LITERAL", type: "STRING", value: "acme" },
    ],
  };
  const eqResult = execute({ operation: "policy_expr_validate", value: eq });
  assert.equal(eqResult.accepted, true);
  const first = { op: "EXISTS", args: [{ kind: "ATTR", source: "TENANT", name: "tenant_id" }] };
  const second = { op: "EXISTS", args: [{ kind: "ATTR", source: "CALLER", name: "caller_id" }] };
  const ordered = [first, second].sort((left, right) => Buffer.compare(Buffer.from(canonicalize(left)), Buffer.from(canonicalize(right))));
  const accepted = execute({ operation: "policy_expr_validate", value: { op: "AND", args: ordered } });
  assert.equal(accepted.accepted, true);
  assert.equal(canonicalSha256(accepted), createHash("sha256").update(Buffer.from(canonicalize({ op: "AND", args: ordered }))).digest("hex"));

  const unsorted = execute({ operation: "policy_expr_validate", value: { op: "AND", args: [first, second] } });
  assertRejected(unsorted, "policy_expr_validate", "invalid_request");
  const duplicate = execute({ operation: "policy_expr_validate", value: { op: "AND", args: [first, first] } });
  assertRejected(duplicate, "policy_expr_validate", "invalid_request");

  let deep = first;
  for (let index = 0; index < 17; index += 1) deep = { op: "NOT", args: [deep] };
  assertRejected(execute({ operation: "policy_expr_validate", value: deep }), "policy_expr_validate", "invalid_request");

  const typeMismatch = {
    op: "EQ",
    args: [
      { kind: "ATTR", source: "TENANT", name: "tenant_id" },
      { kind: "LITERAL", type: "NUMBER", value: 1 },
    ],
  };
  assertRejected(execute({ operation: "policy_expr_validate", value: typeMismatch }), "policy_expr_validate", "invalid_request");

  const unbound = { kind: "ATTR", source: "RESOURCE_ATTRIBUTE", name: "owner-id" };
  const unboundOwner = {
    op: "EQ",
    args: [
      unbound,
      { kind: "LITERAL", type: "STRING", value: "u1" },
    ],
  };
  assert.equal(execute({ operation: "policy_expr_validate", value: unboundOwner }).accepted, true);

  assert.equal(
    execute({ operation: "policy_expr_validate", value: { op: "NOT", args: [unbound] } }).accepted,
    true,
  );
  assertRejected(
    execute({
      operation: "policy_expr_validate",
      value: {
        op: "IN",
        args: [unbound, { kind: "LITERAL", type: "STRING", value: "u1" }],
      },
    }),
    "policy_expr_validate",
    "invalid_request",
  );
  assertRejected(
    execute({
      operation: "policy_expr_validate",
      value: {
        op: "IN",
        args: [
          { kind: "LITERAL", type: "STRING_SET", value: ["u1"] },
          { kind: "LITERAL", type: "STRING_SET", value: ["u1"] },
        ],
      },
    }),
    "policy_expr_validate",
    "invalid_request",
  );

  const unboundNumeric = {
    op: "GT",
    args: [
      { kind: "ATTR", source: "RESOURCE_ATTRIBUTE", name: "risk-score" },
      { kind: "LITERAL", type: "NUMBER", value: 10 },
    ],
  };
  assert.equal(execute({ operation: "policy_expr_validate", value: unboundNumeric }).accepted, true);

  assertRejected(
    execute({ operation: "policy_expr_validate", value: typeMismatch }),
    "policy_expr_validate",
    "invalid_request",
  );
  assert.equal(execute({ operation: "hook_expression_validate", value: unboundOwner }).accepted, true);
});

// OP498: AND/OR operand order is decided on the normalized operand copies, so a
// nested unordered member can never change an operand's rank.
function op498Membership(values) {
  return {
    op: "IN",
    args: [
      { kind: "ATTR", source: "TENANT", name: "tenant_id" },
      { kind: "LITERAL", type: "STRING_SET", value: values },
    ],
  };
}

test("AND and OR operand order is decided on normalized operand copies", (context) => {
  // Static limits only: the 10 ms local deadline has its own controlled-clock tests.
  context.mock.method(performance, "now", () => 0);
  const declared = op498Membership(["z", "a"]);
  const other = op498Membership(["m"]);
  for (const op of ["AND", "OR"]) {
    const accepted = execute({ operation: "policy_expr_validate", value: { op, args: [declared, other] } });
    assert.equal(accepted.accepted, true, op);
    assert.equal(accepted.error_code, null, op);
    assert.equal(validateResult(accepted), true, JSON.stringify(validateResult.errors));
    // Only the nested STRING_SET is canonicalized; the outer args keep the declared order.
    assert.equal(
      accepted.canonical_hex,
      Buffer.from(canonicalize({ op, args: [op498Membership(["a", "z"]), other] })).toString("hex"),
      op,
    );
    assertRejected(
      execute({ operation: "policy_expr_validate", value: { op, args: [other, declared] } }),
      "policy_expr_validate",
      "invalid_request",
    );
  }
});

test("nested AND/OR operands are ranked by their own normalized bytes", (context) => {
  context.mock.method(performance, "now", () => 0);
  const ranked = { op: "OR", args: [op498Membership(["z", "a"]), op498Membership(["m"])] };
  const later = { op: "OR", args: [op498Membership(["m"]), op498Membership(["n"])] };
  const accepted = execute({ operation: "policy_expr_validate", value: { op: "AND", args: [ranked, later] } });
  assert.equal(accepted.accepted, true);
  assert.equal(
    accepted.canonical_hex,
    Buffer.from(canonicalize({
      op: "AND",
      args: [{ op: "OR", args: [op498Membership(["a", "z"]), op498Membership(["m"])] }, later],
    })).toString("hex"),
  );
  assertRejected(
    execute({ operation: "policy_expr_validate", value: { op: "AND", args: [later, ranked] } }),
    "policy_expr_validate",
    "invalid_request",
  );
  // A nested AND/OR still completes its own canonical-order check on normalized copies.
  const unsortedNested = { op: "OR", args: [op498Membership(["m"]), op498Membership(["z", "a"])] };
  const outerPartner = { op: "OR", args: [op498Membership(["m"]), op498Membership(["zz"])] };
  assertRejected(
    execute({ operation: "policy_expr_validate", value: { op: "AND", args: [unsortedNested, outerPartner] } }),
    "policy_expr_validate",
    "invalid_request",
  );
});

test("operands that normalize to identical bytes are rejected as duplicates", (context) => {
  context.mock.method(performance, "now", () => 0);
  const canonical = op498Membership(["a", "z"]);
  const permuted = op498Membership(["z", "a"]);
  for (const op of ["AND", "OR"]) {
    for (const args of [[canonical, permuted], [permuted, canonical]]) {
      assertRejected(
        execute({ operation: "policy_expr_validate", value: { op, args } }),
        "policy_expr_validate",
        "invalid_request",
      );
    }
  }
});

test("data_scope_validate and policy_rbac_compile share the normalized operand order", (context) => {
  context.mock.method(performance, "now", () => 0);
  const declared = op498Membership(["z", "a"]);
  const other = op498Membership(["m"]);
  const scope = sealedDataScope({
    attribute_schema_digest: `sha256:${"0".repeat(64)}`,
    expression: { op: "AND", args: [op498Membership(["a", "z"]), other] },
    policy_revision: "1",
    required_features: [],
    resource_type: "urn:omni:resource:acme.report:report",
    scope_id: "and-or-operand-order",
  });
  scope.expression = { op: "AND", args: [declared, other] };
  const acceptedRequest = dataScopeValidate(scope);
  assert.equal(validateRequest(acceptedRequest), true);
  const accepted = execute(acceptedRequest);
  assert.equal(accepted.accepted, true);
  assert.equal(accepted.digest, scope.scope_digest);
  const canonicalScope = JSON.parse(Buffer.from(accepted.canonical_hex, "hex").toString());
  assert.deepEqual(canonicalScope.expression.args.map((operand) => operand.args[1].value), [["a", "z"], ["m"]]);
  const reversed = structuredClone(scope);
  reversed.expression = { op: "AND", args: [other, declared] };
  assertRejected(execute(dataScopeValidate(reversed)), "data_scope_validate", "invalid_request");

  const compile = (args) => compileRequestRbac({
    role_definitions: [roleDefinition({ permissions: [permission({ conditions: { op: "AND", args } })] })],
  });
  const compiled = execute(compile([declared, other]));
  assert.equal(compiled.accepted, true);
  const [rule] = JSON.parse(Buffer.from(compiled.canonical_hex, "hex")).rules;
  assert.deepEqual(rule.conditions.args.map((operand) => operand.args[1].value), [["a", "z"], ["m"]]);
  assertRejected(execute(compile([other, declared])), "policy_rbac_compile", "invalid_request");
});

// OP503 (OP502-F01): a statically legal caller-sorted AND chain used to be normalized
// and re-serialized once per AND/OR ancestor, which pushed the local 10 ms and aggregate
// 50 ms deadlines over the limit. The frozen-clock test proves both requests stay inside
// every static budget; the work-bound gate below proves normalization remains single-pass.
function op503Comparison(id, setSize, elemLen) {
  return {
    op: "IN",
    args: [
      { kind: "LITERAL", type: "STRING", value: `s${String(id).padStart(4, "0")}` },
      {
        kind: "LITERAL",
        type: "STRING_SET",
        value: Array.from({ length: setSize }, (_, index) =>
          `e${String(index).padStart(elemLen - 1, "0")}`.slice(0, elemLen),
        ),
      },
    ],
  };
}

// Every comparison canonicalizes to the same prefix up to its unique STRING literal, and a
// nested expression canonicalizes to {"args":[{"args":... which ranks before {"kind":, so
// [nested, ...comparisons sorted by that literal] is already caller-sorted and unique.
function op503AndChain(levels, perLevel, setSize, elemLen) {
  let next = 0;
  let node = null;
  for (let level = levels; level >= 1; level -= 1) {
    const comparisons = Array.from({ length: perLevel }, () => op503Comparison(next++, setSize, elemLen));
    comparisons.sort((left, right) => (left.args[0].value < right.args[0].value ? -1 : 1));
    for (const comparison of comparisons) comparison.args[1].value.reverse();
    node = node === null ? { op: "AND", args: comparisons } : { op: "AND", args: [node, ...comparisons] };
  }
  return node;
}

const op503LocalRequest = () => ({
  operation: "policy_expr_validate",
  value: op503AndChain(15, 3, 3, 5),
});

const op503AggregateRequest = () => compileRequestRbac({
  role_definitions: [roleDefinition({
    permissions: Array.from({ length: 6 }, (_, index) => permission({
      permission_id: `read-${String(index).padStart(3, "0")}`,
      conditions: op503AndChain(13, 2, 2, 5),
    })),
  })],
});

test("OP503 deadline regression requests are inside every static budget", (context) => {
  context.mock.method(performance, "now", () => 0);
  for (const [label, request] of [["local", op503LocalRequest()], ["aggregate", op503AggregateRequest()]]) {
    const result = execute(request);
    assert.equal(result.accepted, true, `${label}: ${result.error_code}`);
    assert.equal(result.error_code, null, label);
    assert.equal(validateResult(result), true, JSON.stringify(validateResult.errors));
  }
});

// One normalization pass may clone an operand once while normalizing it and once while
// emitting the normalized value, so three clones per operand leave room for request-level
// clones. Re-normalizing once per AND/OR ancestor exceeds this bound for both requests.
function op503OperandObjects(value) {
  if (value === null || typeof value !== "object") return 0;
  if (Array.isArray(value)) return value.reduce((total, item) => total + op503OperandObjects(item), 0);
  if (typeof value.kind === "string") return 1;
  return Object.values(value).reduce((total, item) => total + op503OperandObjects(item), 0);
}

test("OP503 local and aggregate normalization stay within a single-pass clone bound", (context) => {
  const realClone = globalThis.structuredClone;
  let cloneCalls = 0;
  context.mock.method(globalThis, "structuredClone", (value, options) => {
    cloneCalls += 1;
    return options === undefined ? realClone(value) : realClone(value, options);
  });
  let clockReads = 0;
  context.mock.method(performance, "now", () => {
    clockReads += 1;
    return 0;
  });
  for (const [label, request] of [["local", op503LocalRequest()], ["aggregate", op503AggregateRequest()]]) {
    cloneCalls = 0;
    clockReads = 0;
    const operands = op503OperandObjects(request);
    const result = execute(request);
    assert.equal(result.accepted, true, `${label}: ${result.error_code}`);
    assert.equal(result.error_code, null, label);
    assert.equal(validateResult(result), true, JSON.stringify(validateResult.errors));
    // The dispatcher must consult the frozen clock; otherwise this gate would depend on
    // machine speed again.
    assert.ok(clockReads > 0, `${label}: the dispatcher never read the frozen clock`);
    assert.ok(cloneCalls > 0, `${label}: the dispatcher never cloned an operand`);
    assert.ok(
      cloneCalls <= 3 * operands,
      `${label}: single-pass normalization bound: ${cloneCalls} structuredClone calls for ${operands} operand objects`,
    );
  }
});

test("hook_expression_validate accepts the closed boolean true form", (context) => {
  context.mock.method(performance, "now", () => 0);
  const accepted = execute({ operation: "hook_expression_validate", value: true });
  assert.equal(accepted.accepted, true);
  assert.equal(Buffer.from(accepted.canonical_hex, "hex").toString(), "true");
  const unsortedHook = {
    op: "IN",
    args: [
      { kind: "ATTR", source: "RESOURCE_ATTRIBUTE", name: "tags" },
      { kind: "LITERAL", type: "STRING_SET", value: ["a_z", "a", "Z", "a-z"] },
    ],
  };
  const normalizedHook = {
    ...unsortedHook,
    args: [
      unsortedHook.args[0],
      { ...unsortedHook.args[1], value: ["Z", "a", "a-z", "a_z"] },
    ],
  };
  const normalizedResult = execute({ operation: "hook_expression_validate", value: unsortedHook });
  assert.equal(normalizedResult.accepted, true);
  assert.equal(
    Buffer.from(normalizedResult.canonical_hex, "hex").toString(),
    Buffer.from(canonicalize(normalizedHook)).toString(),
  );
  assertRejected(
    execute({ operation: "hook_expression_validate", value: { operator: "TRUE" } }),
    "hook_expression_validate",
    "invalid_request",
  );
});

test("data_scope_validate covers exact type maps and canonical STRING_SET ordering", (context) => {
  // Hold the monotonic clock still: this test asserts semantics only, and the
  // 10 ms local DataScope deadline has its own controlled-clock tests.
  context.mock.method(performance, "now", () => 0);
  const tenant = dataScopeValidate();
  assert.equal(validateRequest(tenant), true);
  const accepted = execute(tenant);
  assert.equal(accepted.accepted, true);
  assert.equal(accepted.digest, tenant.value.scope_digest);
  assert.deepEqual(accepted.matched_rule_ids, []);

  assertRejected(execute({ ...tenant, unexpected_field: { value: "reject-me" } }), "data_scope_validate", "invalid_request");
  const missingMap = structuredClone(tenant);
  delete missingMap.resource_attribute_type_map;
  assertRejected(execute(missingMap), "data_scope_validate", "invalid_request");

  const owner = ownerScope();
  const ownerRequest = dataScopeValidate(owner, { owner_id: "STRING" });
  const unused = execute(dataScopeValidate(owner, { owner_id: "STRING", unused: "NUMBER" }));
  assertRejected(unused, "data_scope_validate", "integrity_error");
  const missing = execute(dataScopeValidate(owner, {}));
  assertRejected(missing, "data_scope_validate", "invalid_request");

  const stringSet = sealedDataScope({
    attribute_schema_digest: `sha256:${"0".repeat(64)}`,
    expression: {
      op: "IN",
      args: [
        { kind: "ATTR", source: "RESOURCE_ATTRIBUTE", name: "tags" },
        { kind: "LITERAL", type: "STRING_SET", value: ["Z", "a", "a-z", "a_z"] },
      ],
    },
    policy_revision: "1",
    required_features: ["resource-attributes-v1"],
    resource_type: "urn:omni:resource:acme.report:report",
    scope_id: "string-set-scope",
  });
  stringSet.expression.args[1].value = ["a_z", "a", "Z", "a-z"];
  const reordered = execute(dataScopeValidate(stringSet, { tags: "STRING_SET" }));
  assert.equal(reordered.accepted, true);
  assert.equal(reordered.digest, stringSet.scope_digest);
  const canonicalScope = JSON.parse(Buffer.from(reordered.canonical_hex, "hex").toString());
  assert.deepEqual(canonicalScope.expression.args[1].value, ["Z", "a", "a-z", "a_z"]);
  assert.equal(ownerRequest.value.scope_digest, owner.scope_digest);
});

test("data_scope_digest returns the exact scope digest", () => {
  const request = { ...dataScopeValidate(), operation: "data_scope_digest" };
  const result = execute(request);
  assert.equal(result.accepted, true);
  assert.equal(result.digest, request.value.scope_digest);
  assert.equal(validateResult(result), true);
});

test("data_scope_compile returns the canonical deterministic plan", () => {
  const request = compileRequest();
  assert.equal(validateRequest(request), true);
  const result = execute(request);
  assert.equal(result.accepted, true);
  assert.equal(result.digest, domainDigest("omni.foundation.data-scope-plan.v1", JSON.parse(Buffer.from(result.canonical_hex, "hex").toString())));
  const plan = JSON.parse(Buffer.from(result.canonical_hex, "hex").toString());
  assert.equal(plan.schema, "omni.foundation.data-scope-plan.v1");
  assert.equal(plan.scope_digest, request.value.scope_digest);
  assert.deepEqual(plan.operations, ["count", "get", "list"]);

  const mapping = structuredClone(request);
  mapping.field_mapping.fields.extra = "NUMBER";
  assertRejected(execute(mapping), "data_scope_compile", "integrity_error");
  const features = structuredClone(request);
  features.available_features = ["approval-grant-v1"];
  assertRejected(execute(features), "data_scope_compile", "invalid_request");
});

test("feature names are validated against the generated catalog closure before semantics", () => {
  const unknownRequired = tenantScope();
  unknownRequired.required_features = ["unknown-feature"];
  assertRejected(
    execute(dataScopeValidate(unknownRequired)),
    "data_scope_validate",
    "invalid_request",
  );

  const unknownAvailable = compileRequest();
  unknownAvailable.available_features = ["unknown-feature"];
  assertRejected(
    execute(unknownAvailable),
    "data_scope_compile",
    "invalid_request",
  );
});

test("safe integer grammar rejects mathematical integers beyond 2^53-1 before schema", () => {
  for (const token of ["9007199254740992.0", "9007199254740992e0"]) {
    assert.throws(
      () => parseJson(Buffer.from(token)),
      (error) => error instanceof ContractError && error.error_code === "invalid_request",
      token,
    );
  }
  assert.equal(
    parseJson(Buffer.from("9007199254740991.0"), { safeNumberRange: true }),
    9007199254740991,
  );
  assert.equal(
    parseJson(Buffer.from("-9007199254740991e0"), { safeNumberRange: true }),
    -9007199254740991,
  );
  // The default artifact policy keeps the frozen RFC 8785 vectors serializable.
  assert.equal(parseJson(Buffer.from("1e30")), 1e30);
  assert.equal(parseJson(Buffer.from("1e21")), 1e21);
});

test("real monotonic deadline covers the complete public path and keeps a final check", (context) => {
  const clock = [0, 0, 60];
  let index = 0;
  context.mock.method(performance, "now", () => clock[Math.min(index++, clock.length - 1)]);
  const request = {
    operation: "policy_scope_validate",
    value: {
      scope_type: "CALLER",
      tenant_id: "acme",
      caller_id: "portal",
      scope_key: "caller:acme:portal",
    },
  };
  assertRejected(execute(request), "policy_scope_validate", "invalid_request");
});

test("PolicyExpr local deadline accepts 10 ms and rejects 11 ms", (context) => {
  const request = {
    operation: "policy_expr_validate",
    value: {
      op: "EQ",
      args: [
        { kind: "ATTR", source: "TENANT", name: "tenant_id" },
        { kind: "LITERAL", type: "STRING", value: "acme" },
      ],
    },
  };

  let atLimit = 0;
  const atLimitClock = [0, 0, 0, 10, 10];
  context.mock.method(
    performance,
    "now",
    () => atLimitClock[Math.min(atLimit++, atLimitClock.length - 1)],
  );
  assert.equal(execute(request).accepted, true);

  context.mock.restoreAll();
  let overLimit = 0;
  const overLimitClock = [0, 0, 0, 11, 11];
  context.mock.method(
    performance,
    "now",
    () => overLimitClock[Math.min(overLimit++, overLimitClock.length - 1)],
  );
  assertRejected(execute(request), "policy_expr_validate", "invalid_request");
});

test("duplicate raw members and malformed operation bodies fail closed with zero side effects", () => {
  const duplicate = executePolicyOperation(bytes(
    '{"operation":"policy_scope_validate","operation":"policy_expr_validate","value":{}}',
  ));
  assert.equal(duplicate.accepted, false);
  assert.equal(duplicate.error_code, "invalid_request");
  assert.deepEqual(duplicate.suppressed_effects, effects);
  assert.equal(Object.hasOwn(duplicate, "side_effects"), false);
  assert.equal(validateResult(duplicate), true, JSON.stringify(validateResult.errors));

  const nestedDuplicate = executePolicyOperation(bytes(
    '{"operation":"policy_scope_validate","value":{"scope_type":"GLOBAL","scope_type":"TENANT"}}',
  ));
  assert.equal(nestedDuplicate.accepted, false);
  assert.equal(nestedDuplicate.operation, "policy_scope_validate");
  assert.equal(nestedDuplicate.error_code, "invalid_request");
  assert.equal(validateResult(nestedDuplicate), true, JSON.stringify(validateResult.errors));

  // Every routed operation keeps its own identity when the body is malformed;
  // S05-05 leaves no unrouted inventory operation behind.
  for (const operation of generatedCatalog.policy_operation_inventory.map((entry) => entry.operation)) {
    assertRejected(execute({ operation, value: {} }), operation, "invalid_request");
  }
  assert.equal(generatedCatalog.policy_operation_inventory.length, 18);
  assert.equal(stageOperations.length, 18);
});

const unknownSentinel = {
  accepted: false,
  canonical_hex: null,
  decision: null,
  digest: null,
  error_code: "invalid_request",
  matched_rule_ids: [],
  operation: "unknown",
  proof_kind: null,
  provenance_proof: null,
  suppressed_effects: effects,
  value: null,
};

function assertUnknownSentinel(result) {
  assert.deepEqual(result, unknownSentinel);
  assert.equal(Object.hasOwn(result, "side_effects"), false);
  assert.equal(validateResult(result), true, JSON.stringify(validateResult.errors));
}

const rawUtf8 = (text) => Uint8Array.from(Buffer.from(text, "utf8"));
const NUL = String.fromCharCode(0);

const scopeValue = '{"scope_type":"GLOBAL","tenant_id":null,"caller_id":null,"scope_key":"global"}';

function numberRaw(token) {
  return rawUtf8('{"operation":"policy_expr_validate","value":{"op":"EQ","args":[{"kind":"LITERAL","type":"NUMBER","value":' + token + '},{"kind":"LITERAL","type":"NUMBER","value":' + token + '}]}}');
}

test("R2-1 policy numbers are rejected by their parsed IEEE-754 value before schema", () => {
  for (const token of [
    "9007199254740991.5",
    "-9007199254740991.5",
    "9.0071992547409915e15",
    "-9.0071992547409915e15",
    "9007199254740992",
    "1e400",
  ]) {
    assertRejected(executePolicyOperation(numberRaw(token)), "policy_expr_validate", "invalid_request");
  }
  for (const token of ["9007199254740991", "9007199254740991.4", "9.0071992547409914e15", "-9007199254740991", "1.5", "1e3", "-0.0"]) {
    const result = executePolicyOperation(numberRaw(token));
    assert.equal(result.accepted, true, token);
    assert.equal(validateResult(result), true, token);
  }
  const canonical = (token) => executePolicyOperation(numberRaw(token)).canonical_hex;
  assert.equal(canonical("9007199254740991.4"), canonical("9007199254740991"));
  assert.equal(canonical("9.0071992547409914e15"), canonical("9007199254740991"));

  // data_scope_compile: an out-of-range NUMBER literal fails before any digest relation even
  // when the scope digest was sealed over the value the token would round to.
  const riskScope = (literal) => sealedDataScope({
    attribute_schema_digest: "sha256:" + "1".repeat(64),
    expression: {
      op: "LT",
      args: [
        { kind: "ATTR", source: "RESOURCE_ATTRIBUTE", name: "risk" },
        { kind: "LITERAL", type: "NUMBER", value: literal },
      ],
    },
    policy_revision: "1",
    required_features: ["resource-attributes-v1"],
    resource_type: "urn:omni:resource:acme.report:report",
    scope_id: "risk-scope",
  });
  const compile = (scope) => ({
    operation: "data_scope_compile",
    value: scope,
    field_mapping: { digest: "sha256:" + "1".repeat(64), fields: { risk: "NUMBER" } },
    resource_attribute_types: { risk: "NUMBER" },
    available_features: ["resource-attributes-v1"],
    expected_resource_type: "urn:omni:resource:acme.report:report",
    expected_policy_revision: "1",
    operations: ["list"],
  });
  assert.equal(execute(compile(riskScope(10))).accepted, true);
  const sealed = bytes(compile(riskScope(9007199254740992))).toString();
  const rounded = Buffer.from(sealed.replace('"value":9007199254740992', '"value":9007199254740991.5'));
  assert.notEqual(rounded.toString(), sealed);
  assertRejected(executePolicyOperation(rounded), "data_scope_compile", "invalid_request");
});

test("R2-9 a leading UTF-8 BOM is rejected as the unknown sentinel on the policy path", () => {
  const body = bytes(dataScopeValidate());
  const prefixed = new Uint8Array([0xef, 0xbb, 0xbf, ...body]);
  assertUnknownSentinel(executePolicyOperation(prefixed));
  assert.equal(topLevelOperationIdentity(prefixed), null);
  assert.throws(
    () => parseJson(prefixed, { safeNumberRange: true }),
    (error) => error instanceof ContractError && error.error_code === "invalid_request",
  );
  assert.equal(executePolicyOperation(body).accepted, true);
});

test("R2-4 raw rejection identity is the first top-level operation or the unknown sentinel", () => {
  const table = [
    ['{"operation":"policy_scope_validate",', "policy_scope_validate"],
    ['{"operation":"bogus",', "unknown"],
    ['{"operation":"bogus","operation":"policy_scope_validate","value":' + scopeValue + '}', "unknown"],
    ['{"operation":"policy_scope_validate","operation":"policy_scope_validate","value":' + scopeValue + '}', "policy_scope_validate"],
    ['{"value":NaN,"operation":"policy_expr_validate"}', "unknown"],
    ['{"operation":"policy_expr_validate","value":NaN}', "policy_expr_validate"],
    ['{"operation":"policy_expr_validate","value":Infinity}', "policy_expr_validate"],
    ['{"oper' + NUL + 'ation":"policy_scope_validate","value":' + scopeValue + '}', "unknown"],
    ['{"operation":"policy_scope_validate"}' + NUL, "policy_scope_validate"],
    ['{"operation":123,"value":null}', "unknown"],
    ['{"operation":"totally_unknown_v1","value":null}', "unknown"],
    ['{"operation":"policy_decision","value":{}}', "policy_decision"],
    ['{"value":' + scopeValue + ',"operation":"policy_scope_validate"}', "policy_scope_validate", true],
    ['{"value":[1,{"operation":"bogus"}],"operation":"policy_scope_validate"}', "policy_scope_validate"],
    ['{"value":"' + '\\' + 'u0041","operation":"policy_scope_validate"}', "policy_scope_validate"],
    ['{"value":1.5e3,"operation":"policy_scope_validate"}', "policy_scope_validate"],
    ['{"value":tru}', "unknown"],
    ["[]", "unknown"],
    ['{"operation":"policy_scope_validate"} {"operation":"policy_expr_validate"}', "policy_scope_validate"],
  ];
  for (const [text, operation, accepted = false] of table) {
    const result = executePolicyOperation(rawUtf8(text));
    assert.equal(result.operation, operation, text);
    assert.equal(result.accepted, accepted, text);
    assert.equal(result.error_code, accepted ? null : "invalid_request", text);
    assert.equal(validateResult(result), true, text);
    if (!accepted && operation === "unknown") assertUnknownSentinel(result);
  }
  const invalidUtf8 = new Uint8Array([
    ...bytes('{"operation":"policy_scope_validate","value":"'),
    0xff,
    ...bytes('"}'),
  ]);
  assertUnknownSentinel(executePolicyOperation(invalidUtf8));
  assert.equal(topLevelOperationIdentity(invalidUtf8), null);
  // Nothing after the identity is routed or executed: malformed-after-known never
  // returns accepted, and a known identity that fails semantics still names the operation.
  assertRejected(
    executePolicyOperation(rawUtf8('{"operation":"policy_expr_validate","value":{"op":"EQ","args":[]}}')),
    "policy_expr_validate",
    "invalid_request",
  );
});

test("R2-2 UNBOUND operands accept exactly one compatible operator signature", (context) => {
  context.mock.method(performance, "now", () => 0);
  const unbound = (name) => ({ kind: "ATTR", source: "RESOURCE_ATTRIBUTE", name });
  const str = (value) => ({ kind: "LITERAL", type: "STRING", value });
  const set = (value) => ({ kind: "LITERAL", type: "STRING_SET", value });
  const bool = () => ({ op: "EXISTS", args: [{ kind: "ATTR", source: "TENANT", name: "tenant_id" }] });
  const table = [
    [{ op: "IN", args: [unbound("a"), unbound("b")] }, true],
    [{ op: "CONTAINS", args: [unbound("a"), str("x")] }, false],
    [{ op: "CONTAINS", args: [str("x"), unbound("a")] }, true],
    [{ op: "CONTAINS", args: [unbound("a"), unbound("b")] }, false],
    [{ op: "EQ", args: [unbound("a"), str("x")] }, true],
    [{ op: "EQ", args: [unbound("a"), unbound("b")] }, false],
    [{ op: "NOT", args: [unbound("a")] }, true],
    [{ op: "AND", args: [bool(), unbound("a"), unbound("b")] }, true],
    [{ op: "LT", args: [unbound("a"), unbound("b")] }, false],
    [{ op: "STARTS_WITH", args: [unbound("a"), unbound("b")] }, true],
    [{ op: "IN", args: [unbound("a"), unbound("b"), unbound("c")] }, false],
    [{ op: "CONTAINS", args: [unbound("a"), set(["x"])] }, false],
  ];
  for (const [value, accepted] of table) {
    for (const operation of ["policy_expr_validate", "hook_expression_validate"]) {
      const result = execute({ operation, value });
      const label = operation + " " + value.op + " " + JSON.stringify(value.args.map((arg) => arg.type ?? arg.source ?? arg.op));
      assert.equal(result.accepted, accepted, label);
      assert.equal(validateResult(result), true, label);
      if (!accepted) assertRejected(result, operation, "invalid_request");
    }
  }
  // DataScope has no UNBOUND slots: the exact type map selects one IN signature.
  const scope = (attributeType, literalType, literalValue) => sealedDataScope({
    attribute_schema_digest: "sha256:" + "0".repeat(64),
    expression: {
      op: "IN",
      args: [
        { kind: "ATTR", source: "RESOURCE_ATTRIBUTE", name: "tags" },
        { kind: "LITERAL", type: literalType, value: literalValue },
      ],
    },
    policy_revision: "1",
    required_features: ["resource-attributes-v1"],
    resource_type: "urn:omni:resource:acme.report:report",
    scope_id: "ds-" + attributeType.toLowerCase() + "-" + literalType.toLowerCase(),
  });
  assert.equal(execute(dataScopeValidate(scope("STRING", "STRING_SET", ["a"]), { tags: "STRING" })).accepted, true);
  assert.equal(execute(dataScopeValidate(scope("STRING_SET", "STRING_SET", ["a"]), { tags: "STRING_SET" })).accepted, true);
  assertRejected(execute(dataScopeValidate(scope("NUMBER", "STRING_SET", [1]), { tags: "NUMBER" })), "data_scope_validate", "invalid_request");
});

test("R2-5 instruction budgets count STRING_SET elements on strict and normalized expressions", (context) => {
  // The instruction budget is a static count; hold the monotonic clock still so that only the
  // count decides. The 10 ms deadline has its own controlled-clock test above.
  context.mock.method(performance, "now", () => 0);
  const elements = (count) => Array.from({ length: count }, (_, index) => "s" + String(index).padStart(4, "0"));
  const membership = (count) => ({
    op: "IN",
    args: [
      { kind: "ATTR", source: "TENANT", name: "tenant_id" },
      { kind: "LITERAL", type: "STRING_SET", value: elements(count) },
    ],
  });
  // 2 + 2 (operator) + 1 (attribute) + 1 + 4090 (STRING_SET) = 4096.
  const atLimit = execute({ operation: "policy_expr_validate", value: membership(4090) });
  assert.equal(atLimit.accepted, true);
  assert.equal(validateResult(atLimit), true);
  assertRejected(execute({ operation: "policy_expr_validate", value: membership(4091) }), "policy_expr_validate", "invalid_request");
  const reversed = membership(4091);
  reversed.args[1].value.reverse();
  assertRejected(execute({ operation: "policy_expr_validate", value: reversed }), "policy_expr_validate", "invalid_request");
  assertRejected(execute({ operation: "hook_expression_validate", value: membership(4091) }), "hook_expression_validate", "invalid_request");

  const scope = (count) => sealedDataScope({
    attribute_schema_digest: "sha256:" + "0".repeat(64),
    expression: membership(count),
    policy_revision: "1",
    required_features: [],
    resource_type: "urn:omni:resource:acme.report:report",
    scope_id: "ds-budget-" + count,
  });
  // 2 + 2 (operator) + 1 (attribute) + 1 + 2042 (STRING_SET) = 2048.
  const dataScopeAtLimit = execute(dataScopeValidate(scope(2042)));
  assert.equal(dataScopeAtLimit.accepted, true);
  assert.equal(dataScopeAtLimit.digest, scope(2042).scope_digest);
  assertRejected(execute(dataScopeValidate(scope(2043))), "data_scope_validate", "invalid_request");
});

test("R2-6 unknown features fail before type-map and digest relation work", () => {
  assert.deepEqual([...generatedCatalog.features], [
    "approval-grant-v1",
    "policy-ast-v1",
    "policy-rbac-v1",
    "resource-attributes-v1",
    "resource-instance-digest-v1",
  ]);
  const unknownRequired = ownerScope();
  unknownRequired.required_features = [...unknownRequired.required_features, "not-a-catalog-feature-v1"];
  // The extra type-map entry would be integrity_error; the unknown feature wins with invalid_request.
  assertRejected(
    execute(dataScopeValidate(unknownRequired, { owner_id: "STRING", unused: "NUMBER" })),
    "data_scope_validate",
    "invalid_request",
  );
  const unknownAvailable = compileRequest();
  unknownAvailable.available_features = ["not-a-catalog-feature-v1"];
  // The digest mismatch would be integrity_error; the unknown feature wins with invalid_request.
  unknownAvailable.field_mapping.digest = "sha256:" + "2".repeat(64);
  assertRejected(execute(unknownAvailable), "data_scope_compile", "invalid_request");
  // resource-attributes-v1 is a catalog feature now; the compile plan is still deterministic.
  assert.equal(execute(compileRequest()).accepted, true);
});

// ---- S05-03: RBAC source and provenance digests ----

const S05_03_OPERATIONS = ["policy_source_digest", "policy_composition_digest", "policy_rbac_inputs_digest", "policy_rbac_compile"];

function applyMutations(value, mutations = []) {
  const copy = structuredClone(value);
  for (const mutation of mutations) {
    let target = copy;
    for (const key of mutation.path.slice(0, -1)) target = target[key];
    if (mutation.op === "set") target[mutation.path.at(-1)] = structuredClone(mutation.value);
    else delete target[mutation.path.at(-1)];
  }
  return copy;
}

function vectorById(vectorId) {
  const vector = policyVectors.vectors.find((entry) => entry.vector_id === vectorId);
  assert.ok(vector, vectorId);
  return vector;
}

// The frozen inventory values omit the request-level type map and the null
// union members; the generated request schema requires both.
function publicVectorRequest(vector) {
  const input = vector.input;
  const value = applyMutations(input.value_ref ? policyVectors.values[input.value_ref] : input.value, input.mutations);
  const request = { ...value, operation: vector.operation };
  if (S05_03_OPERATIONS.includes(vector.operation) && vector.operation !== "policy_composition_digest") {
    request.resource_attribute_type_map ??= {};
  }
  if (vector.operation === "policy_source_digest") {
    for (const key of ["direct_rule", "role_definition", "role_binding", "permission"]) request[key] ??= null;
  }
  return request;
}

function sha256Hex(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

const callerScope = () => ({ scope_type: "CALLER", tenant_id: "acme", caller_id: "portal", scope_key: "caller:acme:portal" });
const tenantScopeValue = () => ({ scope_type: "TENANT", tenant_id: "acme", caller_id: null, scope_key: "tenant:acme" });
const globalScope = () => ({ scope_type: "GLOBAL", tenant_id: null, caller_id: null, scope_key: "global" });

function permission(overrides = {}) {
  return {
    permission_id: "read",
    actions: ["urn:omni:action:acme.report:read"],
    resource_types: ["urn:omni:resource:acme.report:report"],
    conditions: {
      args: [
        { kind: "ATTR", name: "tenant_id", source: "TENANT" },
        { kind: "LITERAL", type: "STRING", value: "acme" },
      ],
      op: "EQ",
    },
    data_scope: null,
    field_projection: null,
    ...overrides,
  };
}

function roleDefinition(overrides = {}) {
  return {
    role_id: "reader",
    role_revision: "1",
    scope: callerScope(),
    state: "ACTIVE",
    permissions: [permission()],
    not_before: null,
    expires_at: null,
    ...overrides,
  };
}

function roleBinding(overrides = {}) {
  return {
    role_binding_id: "bind-read",
    role_binding_revision: "1",
    role_id: "reader",
    role_definition_revision: "1",
    scope: callerScope(),
    state: "ACTIVE",
    principal_selector: { kind: "USER_ID", value: "u1" },
    not_before: null,
    expires_at: null,
    ...overrides,
  };
}

function effectiveAction(overrides = {}) {
  return { ...structuredClone(policyVectors.values.ea), ...overrides };
}

function sourceRequest(overrides = {}) {
  return {
    operation: "policy_source_digest",
    source_kind: "ROLE_BINDING",
    scope: callerScope(),
    role_definition: roleDefinition(),
    role_binding: roleBinding(),
    permission: permission(),
    direct_rule: null,
    resource_attribute_type_map: {},
    ...overrides,
  };
}

function directRule(overrides = {}) {
  return {
    rule_id: "direct-allow",
    rule_revision: "1",
    rule_origin: "DIRECT",
    effect: "ALLOW",
    principal_selector: { kind: "USER_ID", value: "u1" },
    actions: ["urn:omni:action:acme.report:read"],
    resource_types: ["urn:omni:resource:acme.report:report"],
    conditions: null,
    data_scope: null,
    field_projection: { fields: ["owner_id", "department_id"] },
    approval_template_id: null,
    approval_template_revision: null,
    source_role_binding_id: null,
    source_role_binding_revision: null,
    source_role_definition_revision: null,
    source_permission_id: null,
    source_scope: callerScope(),
    source_revision: "1",
    source_digest: `sha256:${"a".repeat(64)}`,
    not_before: null,
    expires_at: null,
    required_features: ["policy-rbac-v1"],
    ...overrides,
  };
}

function directSourceRequest(overrides = {}) {
  return sourceRequest({
    source_kind: "DIRECT",
    role_definition: null,
    role_binding: null,
    permission: null,
    direct_rule: directRule(),
    ...overrides,
  });
}

function compositionRequest(overrides = {}) {
  return {
    operation: "policy_composition_digest",
    scope: callerScope(),
    rbac_compiler_owner: "foundation",
    rbac_compiler_version: "rbac-to-policy.v1",
    rbac_compiler_revision: "1",
    policy_dependencies: ["global", "tenant", "caller"].map((kind, index) => ({
      scope: [globalScope(), tenantScopeValue(), callerScope()][index],
      revision: "1",
      digest: `sha256:${String(index).repeat(64)}`,
      rbac_input_digest: `sha256:${String(index + 4).repeat(64)}`,
    })),
    ...overrides,
  };
}

function inputsRequest(overrides = {}) {
  return {
    operation: "policy_rbac_inputs_digest",
    inputs: [
      { scope: globalScope(), role_definitions: [roleDefinition({ scope: globalScope() })], role_bindings: [roleBinding({ scope: globalScope() })] },
      { scope: tenantScopeValue(), role_definitions: [roleDefinition({ scope: tenantScopeValue() })], role_bindings: [roleBinding({ scope: tenantScopeValue() })] },
    ],
    resource_attribute_type_map: {},
    ...overrides,
  };
}

function compileRequestRbac(overrides = {}) {
  return {
    operation: "policy_rbac_compile",
    effective_now: "2026-11-25T00:00:00.000Z",
    policy_revision: "1",
    scope: callerScope(),
    role_definitions: [roleDefinition()],
    role_bindings: [roleBinding()],
    effective_actions: [effectiveAction()],
    resource_attribute_type_map: {},
    ...overrides,
  };
}

test("S05-03 accepted results match the generated golden digests byte for byte", (context) => {
  // Hold the monotonic clock still: this test asserts semantics only. The local 10 ms and
  // aggregate 50 ms deadlines are covered by the injected-clock tests below.
  context.mock.method(performance, "now", () => 0);
  const accepted = [
    ["policy.source.accept.role-binding", "6cee25eca7369128819fac69f106b0a25f658492102d2279dd2262fbbd89fdaf", "sha256:b7100de4a4a41810380534ed4e6d88af7ac5045356f4dfe7a1f1def6cbf5e74d"],
    ["policy.composition.accept", "5f988cf23ea66a765c65026257db6cf2f12de8d3c6c5fe3cdcf3d388c74679d6", "sha256:4201a0e63adec2286a9e8b1e2d9dee307c0d8ae8bf75a289b6ac5615990be937"],
    ["policy.rbac-inputs.accept", "7e2e85e3f10fb365b4cef37243fd76601f6d1485d5f8ac47877e213ee96fca0a", "sha256:3ee0dcc13878f6894d11cbcce5ee3ec5de34ed471806d8c457da8c8607393684"],
    ["policy.rbac-inputs.accept.inactive-history", "e97ad42402bec6d9bff19d841a82dbb36d3be7fbf4bc2c4ed214d63d999ad4aa", "sha256:af00ca981ce1c94296bd52ebcc49096a4f8778eab901e111a4c8350d07d08452"],
    ["policy.rbac.compile.accept", "021c662e8d15270d693ec5801865057eeed5c945ae5432b2f14f862a201a9f70", "sha256:79f0febfbdc8942e77abc38fed5185d8f8eb2d6a310295f6ff904e4eeef0cef0"],
    ["policy.rbac.accept.canonical-permission-order", "b57d3a39dc1eabb07c029a424e4ede282b8a756f2d5486121883f16499bcbfde", "sha256:d285e95ca99eb82b245571581d0bf55956d7f1dee81f24153e2519adcffe6c55"],
    ["policy.rbac.compile.accept.disabled-stale-revision", "aba9ce672ddff9ffe5b15afd6f1e3325d5bdc155d6be885cee8d303aefed534e", "sha256:309a1e720131d01b9303a319fc5a41c964d7dec524b8ab72ab10d8d4146638b1"],
    ["policy.rbac.compile.accept.revoked-missing-revision", "aba9ce672ddff9ffe5b15afd6f1e3325d5bdc155d6be885cee8d303aefed534e", "sha256:309a1e720131d01b9303a319fc5a41c964d7dec524b8ab72ab10d8d4146638b1"],
  ];
  for (const [vectorId, canonicalSha256, digest] of accepted) {
    const vector = vectorById(vectorId);
    const request = publicVectorRequest(vector);
    assert.equal(validateRequest(request), true, vectorId);
    const result = execute(request);
    assert.equal(result.accepted, true, vectorId);
    assert.equal(result.operation, vector.operation, vectorId);
    assert.equal(result.error_code, null, vectorId);
    assert.equal(result.digest, digest, vectorId);
    assert.equal(result.digest, vector.expected.digest, vectorId);
    assert.equal(result.canonical_hex, vector.expected.canonical_hex, vectorId);
    assert.equal(sha256Hex(Buffer.from(result.canonical_hex, "hex")), canonicalSha256, vectorId);
    assert.equal(result.value, null, vectorId);
    assert.equal(result.decision, null, vectorId);
    assert.deepEqual(result.matched_rule_ids, [], vectorId);
    assert.deepEqual(result.suppressed_effects, [], vectorId);
    assert.equal(validateResult(result), true, vectorId);
    // Idempotence: canonicalizing the canonical bytes again must not change them.
    assert.equal(Buffer.from(canonicalize(JSON.parse(Buffer.from(result.canonical_hex, "hex")))).toString("hex"), result.canonical_hex, vectorId);
  }

  const source = execute(publicVectorRequest(vectorById("policy.source.accept.role-binding")));
  const sourcePreimage = JSON.parse(Buffer.from(source.canonical_hex, "hex"));
  assert.deepEqual(Object.keys(sourcePreimage).sort(), ["permission", "role_binding", "role_definition", "scope"]);
  assert.equal(Object.hasOwn(sourcePreimage, "source_kind"), false);

  const fragment = JSON.parse(Buffer.from(execute(publicVectorRequest(vectorById("policy.rbac.compile.accept"))).canonical_hex, "hex"));
  assert.deepEqual(Object.keys(fragment).sort(), ["effective_actions", "policy_revision", "rules", "scope"]);
  assert.equal(fragment.rules.length, 1);
  const [rule] = fragment.rules;
  assert.equal(rule.rule_id, "rb-eee1adfc380158d9b8fefd190ef6798f857d14943359ccf8e2fbee7b930a47d3");
  assert.equal(rule.source_digest, "sha256:b7100de4a4a41810380534ed4e6d88af7ac5045356f4dfe7a1f1def6cbf5e74d");
  assert.equal(rule.source_digest, source.digest);
  assert.deepEqual(rule.required_features, ["policy-ast-v1", "policy-rbac-v1"]);
  assert.equal(rule.effect, "ALLOW");
  assert.equal(rule.rule_origin, "ROLE_BINDING");
  assert.equal(rule.rule_revision, "1");
  assert.equal(rule.source_revision, "1");
  assert.equal(rule.source_role_binding_id, "bind-read");
  assert.equal(rule.source_role_binding_revision, "1");
  assert.equal(rule.source_role_definition_revision, "1");
  assert.equal(rule.source_permission_id, "read");
  assert.deepEqual(rule.source_scope, callerScope());
  assert.deepEqual(rule.principal_selector, { kind: "USER_ID", value: "u1" });
  assert.equal(rule.not_before, null);
  assert.equal(rule.expires_at, null);
  assert.deepEqual(rule.module_ids, []);
  // The generated golden rule carries these 23 members (the specification text says 22).
  assert.deepEqual(Object.keys(rule).sort(), [
    "actions", "approval_template_id", "approval_template_revision", "conditions", "data_scope", "effect",
    "expires_at", "field_projection", "module_ids", "not_before", "principal_selector", "required_features",
    "resource_types", "rule_id", "rule_origin", "rule_revision", "source_digest", "source_permission_id",
    "source_revision", "source_role_binding_id", "source_role_binding_revision", "source_role_definition_revision",
    "source_scope",
  ]);
  const ordered = JSON.parse(Buffer.from(execute(publicVectorRequest(vectorById("policy.rbac.accept.canonical-permission-order"))).canonical_hex, "hex"));
  assert.deepEqual(ordered.rules.map((item) => item.source_permission_id), ["a-z", "a_z"]);
  for (const item of ordered.rules) assert.deepEqual(item.required_features, ["policy-rbac-v1"]);
  assert.deepEqual(ordered.role_definitions, undefined);
  const empty = JSON.parse(Buffer.from(execute(publicVectorRequest(vectorById("policy.rbac.compile.accept.disabled-stale-revision"))).canonical_hex, "hex"));
  assert.deepEqual(empty.rules, []);
});

test("S05-03 generated rejection vectors keep their operation identity and closed result shape", (context) => {
  // Hold the monotonic clock still: this test asserts semantics only. The local 10 ms and
  // aggregate 50 ms deadlines are covered by the injected-clock tests below.
  context.mock.method(performance, "now", () => 0);
  const table = [
    ["policy.rbac-inputs.reject-cross-scope", "integrity_error"],
    ["policy.rbac.compile.reject-missing-revision", "invalid_request"],
    ["policy.rbac.compile.reject-noncanonical-condition", "invalid_request"],
    ["policy.rbac.reject-duplicate-role-element", "invalid_request"],
    ["policy.rbac.reject-conflict-role-identity", "invalid_request"],
    ["policy.rbac.reject-duplicate-binding-element", "invalid_request"],
    ["policy.rbac.reject-conflict-binding-identity", "invalid_request"],
    ["policy.rbac.reject-missing-effective-now", "invalid_request"],
    ["policy.rbac.reject-missing-input", "invalid_request"],
    ["policy.rbac.compile.reject.active-stale-revision", "invalid_request"],
  ];
  for (const [vectorId, errorCode] of table) {
    const vector = vectorById(vectorId);
    const result = execute(publicVectorRequest(vector));
    assertRejected(result, vector.operation, errorCode);
    assert.equal(vector.expected.accepted, false, vectorId);
    assert.equal(vector.expected.error_code, errorCode, vectorId);
  }
});

test("policy_source_digest enforces scope keys, the union shape and cross-scope integrity", (context) => {
  // Hold the monotonic clock still: this test asserts semantics only. The local 10 ms and
  // aggregate 50 ms deadlines are covered by the injected-clock tests below.
  context.mock.method(performance, "now", () => 0);
  const inconsistent = sourceRequest({ scope: { scope_type: "TENANT", tenant_id: "acme", caller_id: null, scope_key: "tenant:other" } });
  assertRejected(execute(inconsistent), "policy_source_digest", "invalid_request");
  const roleBindingWithDirect = sourceRequest({ direct_rule: directRule() });
  assertRejected(execute(roleBindingWithDirect), "policy_source_digest", "invalid_request");
  const directWithPermission = directSourceRequest({ permission: permission() });
  assertRejected(execute(directWithPermission), "policy_source_digest", "invalid_request");
  const directWithoutRule = directSourceRequest({ direct_rule: null });
  assertRejected(execute(directWithoutRule), "policy_source_digest", "invalid_request");
  assertRejected(
    execute(sourceRequest({ role_definition: roleDefinition({ scope: tenantScopeValue() }) })),
    "policy_source_digest",
    "integrity_error",
  );
  assertRejected(
    execute(sourceRequest({ role_binding: roleBinding({ scope: tenantScopeValue() }) })),
    "policy_source_digest",
    "integrity_error",
  );
  assertRejected(
    execute(directSourceRequest({ direct_rule: directRule({ source_scope: globalScope() }) })),
    "policy_source_digest",
    "integrity_error",
  );
  // A malformed nested scope key is a cross-scope relation, not a request-scope defect.
  assertRejected(
    execute(sourceRequest({ role_binding: roleBinding({ scope: { ...callerScope(), scope_key: "caller:acme:other" } }) })),
    "policy_source_digest",
    "integrity_error",
  );
});

test("policy_source_digest checks membership, revision and DIRECT provenance relations", (context) => {
  // Hold the monotonic clock still: this test asserts semantics only. The local 10 ms and
  // aggregate 50 ms deadlines are covered by the injected-clock tests below.
  context.mock.method(performance, "now", () => 0);
  // F-10: duplicate or conflicting permission identities inside role_definition.permissions
  // are rejected after the union shape and before cross-scope integrity.
  assertRejected(
    execute(sourceRequest({ role_definition: roleDefinition({ permissions: [permission(), permission()] }) })),
    "policy_source_digest",
    "invalid_request",
  );
  assertRejected(
    execute(sourceRequest({
      role_definition: roleDefinition({ permissions: [permission(), permission({ conditions: null })] }),
    })),
    "policy_source_digest",
    "invalid_request",
  );
  assertRejected(
    execute(sourceRequest({
      role_definition: roleDefinition({ scope: tenantScopeValue(), permissions: [permission(), permission()] }),
    })),
    "policy_source_digest",
    "invalid_request",
  );
  assertRejected(
    execute(sourceRequest({ permission: permission({ actions: ["urn:omni:action:acme.report:export"] }) })),
    "policy_source_digest",
    "integrity_error",
  );
  assertRejected(
    execute(sourceRequest({ permission: permission({ permission_id: "write" }) })),
    "policy_source_digest",
    "integrity_error",
  );
  // Order-only differences inside the unordered permission arrays are the same member.
  const reordered = sourceRequest({
    permission: permission({ actions: ["urn:omni:action:acme.report:read", "urn:omni:action:acme.report:export"] }),
    role_definition: roleDefinition({ permissions: [permission({ actions: ["urn:omni:action:acme.report:export", "urn:omni:action:acme.report:read"] })] }),
  });
  assert.equal(execute(reordered).accepted, true);
  assertRejected(
    execute(sourceRequest({ role_binding: roleBinding({ role_id: "writer" }) })),
    "policy_source_digest",
    "integrity_error",
  );
  assertRejected(
    execute(sourceRequest({ role_binding: roleBinding({ role_definition_revision: "2" }) })),
    "policy_source_digest",
    "invalid_request",
  );
  // Revision drift on a non-ACTIVE binding is still checked by the standalone source digest.
  assertRejected(
    execute(sourceRequest({ role_binding: roleBinding({ state: "DISABLED", role_definition_revision: "999" }) })),
    "policy_source_digest",
    "invalid_request",
  );
  const undeclared = permission({
    conditions: {
      op: "EQ",
      args: [
        { kind: "ATTR", name: "owner_id", source: "RESOURCE_ATTRIBUTE" },
        { kind: "LITERAL", type: "STRING", value: "u1" },
      ],
    },
  });
  assertRejected(execute(sourceRequest({ permission: undeclared })), "policy_source_digest", "invalid_request");
  const declared = sourceRequest({
    permission: undeclared,
    role_definition: roleDefinition({ permissions: [undeclared] }),
    resource_attribute_type_map: { owner_id: "STRING", unused: "NUMBER" },
  });
  assert.equal(execute(declared).accepted, true, "unused type-map keys are allowed");

  const direct = execute(directSourceRequest());
  assert.equal(direct.accepted, true);
  assert.equal(direct.digest, domainDigest("omni.foundation.policy-source.v1", JSON.parse(Buffer.from(direct.canonical_hex, "hex"))));
  const directPreimage = JSON.parse(Buffer.from(direct.canonical_hex, "hex"));
  assert.deepEqual(Object.keys(directPreimage).sort(), ["direct_rule", "scope"]);
  // F-01: the input source_digest is excluded from the preimage (pinned to null), so any
  // placeholder yields the same result and backfilling the result digest is a fixed point.
  assert.equal(directPreimage.direct_rule.source_digest, null);
  for (const placeholder of [`sha256:${"0".repeat(64)}`, `sha256:${"1".repeat(64)}`]) {
    const placeholderResult = execute(directSourceRequest({ direct_rule: directRule({ source_digest: placeholder }) }));
    assert.equal(placeholderResult.accepted, true, placeholder);
    assert.equal(placeholderResult.canonical_hex, direct.canonical_hex, placeholder);
    assert.equal(placeholderResult.digest, direct.digest, placeholder);
  }
  const backfilled = execute(directSourceRequest({ direct_rule: directRule({ source_digest: direct.digest }) }));
  assert.equal(backfilled.accepted, true);
  assert.equal(backfilled.canonical_hex, direct.canonical_hex);
  assert.equal(backfilled.digest, direct.digest);
  assert.deepEqual(directPreimage.direct_rule.field_projection.fields, ["department_id", "owner_id"]);
  assert.deepEqual(directPreimage.direct_rule.required_features, ["policy-rbac-v1"]);
  const withModuleIds = directSourceRequest({ direct_rule: directRule({ module_ids: ["m2", "m1"] }) });
  const modulePreimage = JSON.parse(Buffer.from(execute(withModuleIds).canonical_hex, "hex"));
  assert.deepEqual(modulePreimage.direct_rule.module_ids, ["m1", "m2"]);
  // Ruling: an omitted optional module_ids normalizes to the explicit empty array, so the
  // omitted and explicit [] forms produce byte-identical canonical output and digest.
  assert.deepEqual(directPreimage.direct_rule.module_ids, []);
  assert.equal(Object.hasOwn(directPreimage.direct_rule, "module_ids"), true);
  const explicitEmpty = directSourceRequest({ direct_rule: directRule({ module_ids: [] }) });
  assert.equal(validateRequest(explicitEmpty), true);
  const explicitEmptyResult = execute(explicitEmpty);
  assert.equal(explicitEmptyResult.accepted, true);
  assert.equal(explicitEmptyResult.canonical_hex, direct.canonical_hex);
  assert.equal(explicitEmptyResult.digest, direct.digest);
  // F-04: DIRECT provenance relations are integrity errors (the ROLE_BINDING revision
  // relation below stays invalid_request per the frozen vector).
  assertRejected(execute(directSourceRequest({ direct_rule: directRule({ rule_origin: "ROLE_BINDING" }) })), "policy_source_digest", "integrity_error");
  assertRejected(execute(directSourceRequest({ direct_rule: directRule({ source_role_binding_id: "bind-read" }) })), "policy_source_digest", "integrity_error");
  assertRejected(execute(directSourceRequest({ direct_rule: directRule({ source_permission_id: "read" }) })), "policy_source_digest", "integrity_error");
  assertRejected(execute(directSourceRequest({ direct_rule: directRule({ source_revision: "2" }) })), "policy_source_digest", "integrity_error");
});

test("policy_composition_digest orders dependencies and binds them to the target scope", (context) => {
  // Hold the monotonic clock still: this test asserts semantics only. The local 10 ms and
  // aggregate 50 ms deadlines are covered by the injected-clock tests below.
  context.mock.method(performance, "now", () => 0);
  const request = compositionRequest();
  assert.equal(validateRequest(request), true);
  const accepted = execute(request);
  assert.equal(accepted.accepted, true);
  assert.equal(accepted.digest, domainDigest("omni.foundation.policy-composition.v1", JSON.parse(Buffer.from(accepted.canonical_hex, "hex"))));
  assertRejected(
    execute(compositionRequest({ policy_dependencies: [...request.policy_dependencies].reverse() })),
    "policy_composition_digest",
    "invalid_request",
  );
  assertRejected(
    execute(compositionRequest({ policy_dependencies: [request.policy_dependencies[0], request.policy_dependencies[0]] })),
    "policy_composition_digest",
    "invalid_request",
  );
  assertRejected(
    execute(compositionRequest({ policy_dependencies: [request.policy_dependencies[2], request.policy_dependencies[1]] })),
    "policy_composition_digest",
    "invalid_request",
  );
  const otherTenant = compositionRequest();
  otherTenant.policy_dependencies[1].scope = { scope_type: "TENANT", tenant_id: "other", caller_id: null, scope_key: "tenant:other" };
  assertRejected(execute(otherTenant), "policy_composition_digest", "integrity_error");
  const otherCaller = compositionRequest();
  otherCaller.policy_dependencies[2].scope = { ...callerScope(), caller_id: "other", scope_key: "caller:acme:other" };
  assertRejected(execute(otherCaller), "policy_composition_digest", "integrity_error");
  const tenantTarget = compositionRequest({ scope: tenantScopeValue(), policy_dependencies: request.policy_dependencies.slice(0, 2) });
  assert.equal(execute(tenantTarget).accepted, true);
  const tenantTargetWithCaller = compositionRequest({ scope: tenantScopeValue() });
  assertRejected(execute(tenantTargetWithCaller), "policy_composition_digest", "integrity_error");
  const globalTarget = compositionRequest({ scope: globalScope(), policy_dependencies: [request.policy_dependencies[0]] });
  assert.equal(execute(globalTarget).accepted, true);
  assertRejected(
    execute(compositionRequest({ scope: globalScope(), policy_dependencies: request.policy_dependencies.slice(0, 2) })),
    "policy_composition_digest",
    "integrity_error",
  );
  assertRejected(
    execute(compositionRequest({ policy_dependencies: [{ ...request.policy_dependencies[0], scope: { ...globalScope(), scope_key: "tenant:acme" } }] })),
    "policy_composition_digest",
    "invalid_request",
  );
  assertRejected(
    execute(compositionRequest({ scope: { ...callerScope(), scope_key: "caller:acme:other" } })),
    "policy_composition_digest",
    "invalid_request",
  );
  assertRejected(execute(compositionRequest({ rbac_compiler_owner: "BAD OWNER" })), "policy_composition_digest", "invalid_request");
  assertRejected(execute(compositionRequest({ rbac_compiler_version: "rbac-to-policy.v2" })), "policy_composition_digest", "invalid_request");
  assertRejected(execute(compositionRequest({ rbac_compiler_revision: "01" })), "policy_composition_digest", "invalid_request");
});

test("policy_rbac_inputs_digest sorts inputs by scope and keeps inactive history without relation checks", (context) => {
  // Hold the monotonic clock still: this test asserts semantics only. The local 10 ms and
  // aggregate 50 ms deadlines are covered by the injected-clock tests below.
  context.mock.method(performance, "now", () => 0);
  const ordered = execute(inputsRequest());
  assert.equal(ordered.accepted, true);
  const reordered = inputsRequest();
  reordered.inputs.reverse();
  assert.equal(execute(reordered).canonical_hex, ordered.canonical_hex);
  const preimage = JSON.parse(Buffer.from(ordered.canonical_hex, "hex"));
  assert.equal(preimage.length, 2);
  assert.deepEqual(preimage.map((input) => input.scope.scope_type), ["GLOBAL", "TENANT"]);
  const callerInput = { scope: callerScope(), role_definitions: [], role_bindings: [roleBinding({ scope: callerScope(), state: "DISABLED", role_definition_revision: "999" })] };
  const withHistory = execute(inputsRequest({ inputs: [inputsRequest().inputs[1], inputsRequest().inputs[0], callerInput] }));
  assert.equal(withHistory.accepted, true, "DISABLED bindings skip membership and revision checks");
  assert.deepEqual(JSON.parse(Buffer.from(withHistory.canonical_hex, "hex")).map((input) => input.scope.scope_type), ["GLOBAL", "TENANT", "CALLER"]);
  const sameScope = inputsRequest();
  sameScope.inputs.push(structuredClone(sameScope.inputs[0]));
  assertRejected(execute(sameScope), "policy_rbac_inputs_digest", "invalid_request");
  const duplicateRole = inputsRequest();
  duplicateRole.inputs[0].role_definitions.push(structuredClone(duplicateRole.inputs[0].role_definitions[0]));
  assertRejected(execute(duplicateRole), "policy_rbac_inputs_digest", "invalid_request");
  const conflictBinding = inputsRequest();
  conflictBinding.inputs[0].role_bindings.push(roleBinding({ scope: globalScope(), role_binding_revision: "2" }));
  assertRejected(execute(conflictBinding), "policy_rbac_inputs_digest", "invalid_request");
  const duplicatePermission = inputsRequest();
  duplicatePermission.inputs[0].role_definitions[0].permissions.push(permission({ actions: ["urn:omni:action:acme.report:export"] }));
  assertRejected(execute(duplicatePermission), "policy_rbac_inputs_digest", "invalid_request");
  const crossScope = inputsRequest();
  crossScope.inputs[1].role_bindings[0].scope = globalScope();
  assertRejected(execute(crossScope), "policy_rbac_inputs_digest", "integrity_error");
  const inactiveCrossScope = inputsRequest();
  inactiveCrossScope.inputs[1].role_bindings[0] = roleBinding({ scope: globalScope(), state: "REVOKED" });
  assertRejected(execute(inactiveCrossScope), "policy_rbac_inputs_digest", "integrity_error");
  const missingRole = inputsRequest();
  missingRole.inputs[0].role_bindings[0].role_id = "writer";
  assertRejected(execute(missingRole), "policy_rbac_inputs_digest", "integrity_error");
  const staleRevision = inputsRequest();
  staleRevision.inputs[0].role_bindings[0].role_definition_revision = "999";
  assertRejected(execute(staleRevision), "policy_rbac_inputs_digest", "invalid_request");
  assertRejected(
    execute(inputsRequest({ inputs: [{ ...inputsRequest().inputs[0], scope: { ...globalScope(), scope_key: "tenant:acme" } }] })),
    "policy_rbac_inputs_digest",
    "invalid_request",
  );
  const reorderedRoles = inputsRequest();
  reorderedRoles.inputs[0].role_definitions = [
    roleDefinition({ scope: globalScope() }),
    roleDefinition({ scope: globalScope(), role_id: "aaa", permissions: [permission({ permission_id: "z" })] }),
  ];
  const rolesPreimage = JSON.parse(Buffer.from(execute(reorderedRoles).canonical_hex, "hex"));
  // Elements sort by their complete JCS bytes: the permission bodies differ before role_id,
  // so "reader" (permission read) precedes "aaa" (permission z) even though aaa < reader.
  const byJcs = [...reorderedRoles.inputs[0].role_definitions].sort((left, right) =>
    Buffer.compare(Buffer.from(canonicalize(left)), Buffer.from(canonicalize(right))));
  assert.deepEqual(rolesPreimage[0].role_definitions.map((role) => role.role_id), byJcs.map((role) => role.role_id));
  assert.deepEqual(rolesPreimage[0].role_definitions.map((role) => role.role_id), ["reader", "aaa"]);
});

test("policy_rbac_compile rejects relation drift before filtering and filters time windows afterwards", (context) => {
  // Hold the monotonic clock still: this test asserts semantics only. The local 10 ms and
  // aggregate 50 ms deadlines are covered by the injected-clock tests below.
  context.mock.method(performance, "now", () => 0);
  const base = compileRequestRbac();
  assert.equal(execute(base).accepted, true);
  assertRejected(
    execute(compileRequestRbac({ role_bindings: [roleBinding({ role_id: "writer" })] })),
    "policy_rbac_compile",
    "integrity_error",
  );
  assertRejected(
    execute(compileRequestRbac({ role_bindings: [roleBinding({ role_definition_revision: "2" })] })),
    "policy_rbac_compile",
    "invalid_request",
  );
  assertRejected(
    execute(compileRequestRbac({ role_bindings: [roleBinding({ scope: tenantScopeValue() })] })),
    "policy_rbac_compile",
    "integrity_error",
  );
  assertRejected(
    execute(compileRequestRbac({ role_definitions: [roleDefinition({ scope: globalScope() })] })),
    "policy_rbac_compile",
    "integrity_error",
  );
  assertRejected(
    execute(compileRequestRbac({ scope: { ...callerScope(), scope_key: "caller:acme:other" } })),
    "policy_rbac_compile",
    "invalid_request",
  );
  const notYetEffective = execute(compileRequestRbac({ role_bindings: [roleBinding({ not_before: "2026-11-25T00:00:00.001Z" })] }));
  assert.equal(notYetEffective.accepted, true);
  assert.deepEqual(JSON.parse(Buffer.from(notYetEffective.canonical_hex, "hex")).rules, []);
  const expiredAtNow = execute(compileRequestRbac({ role_bindings: [roleBinding({ expires_at: "2026-11-25T00:00:00.000Z" })] }));
  assert.equal(expiredAtNow.accepted, true);
  assert.deepEqual(JSON.parse(Buffer.from(expiredAtNow.canonical_hex, "hex")).rules, []);
  const filteredMissingRole = execute(compileRequestRbac({
    role_bindings: [roleBinding({ role_id: "writer", expires_at: "2026-11-25T00:00:00.000Z" })],
    role_definitions: [],
  }));
  assert.equal(filteredMissingRole.accepted, true);
  const roleNotYetEffective = execute(compileRequestRbac({ role_definitions: [roleDefinition({ not_before: "2026-11-26T00:00:00.000Z" })] }));
  assert.equal(roleNotYetEffective.accepted, true);
  assert.deepEqual(JSON.parse(Buffer.from(roleNotYetEffective.canonical_hex, "hex")).rules, []);
  const roleExpired = execute(compileRequestRbac({ role_definitions: [roleDefinition({ state: "DISABLED" })] }));
  assert.deepEqual(JSON.parse(Buffer.from(roleExpired.canonical_hex, "hex")).rules, []);
  const twoBindings = execute(compileRequestRbac({
    role_bindings: [roleBinding({ role_binding_id: "bind-b", role_binding_revision: "2" }), roleBinding()],
  }));
  const twoRules = JSON.parse(Buffer.from(twoBindings.canonical_hex, "hex")).rules;
  assert.equal(twoRules.length, 2);
  assert.notEqual(twoRules[0].rule_id, twoRules[1].rule_id);
  assert.equal(twoRules[0].source_role_binding_id !== twoRules[1].source_role_binding_id, true);
});

test("policy_rbac_compile verifies descriptor and DataScope digests and rejects duplicate actions", (context) => {
  // Hold the monotonic clock still: this test asserts semantics only. The local 10 ms and
  // aggregate 50 ms deadlines are covered by the injected-clock tests below.
  context.mock.method(performance, "now", () => 0);
  const tamperedDescriptor = compileRequestRbac({ effective_actions: [effectiveAction({ action_descriptor_digest: `sha256:${"f".repeat(64)}` })] });
  assertRejected(execute(tamperedDescriptor), "policy_rbac_compile", "integrity_error");
  // F-03: duplicate effective actions are a structural defect and outrank digest drift,
  // for identical elements and for same-action conflicting bodies alike.
  assertRejected(
    execute(compileRequestRbac({ effective_actions: [effectiveAction({ action_descriptor_digest: `sha256:${"f".repeat(64)}` }), effectiveAction({ action_descriptor_digest: `sha256:${"f".repeat(64)}` })] })),
    "policy_rbac_compile",
    "invalid_request",
  );
  assertRejected(
    execute(compileRequestRbac({ effective_actions: [effectiveAction({ action_descriptor_digest: `sha256:${"f".repeat(64)}` }), effectiveAction({ action_descriptor_digest: `sha256:${"e".repeat(64)}` })] })),
    "policy_rbac_compile",
    "invalid_request",
  );
  assertRejected(
    execute(compileRequestRbac({ effective_actions: [effectiveAction(), effectiveAction()] })),
    "policy_rbac_compile",
    "invalid_request",
  );
  const conflictingAction = effectiveAction({ manifest_digest: `sha256:${"f".repeat(64)}` });
  conflictingAction.action_descriptor_digest = domainDigest("omni.foundation.effective-action-descriptor.v1", Object.fromEntries(Object.entries(conflictingAction).filter(([key]) => key !== "action_descriptor_digest")));
  assertRejected(
    execute(compileRequestRbac({ effective_actions: [effectiveAction(), conflictingAction] })),
    "policy_rbac_compile",
    "invalid_request",
  );
  const ownerDataScope = ownerScope();
  const withDataScope = compileRequestRbac({
    role_definitions: [roleDefinition({ permissions: [permission({ data_scope: ownerDataScope })] })],
    resource_attribute_type_map: { owner_id: "STRING", unused: "NUMBER" },
  });
  const compiled = execute(withDataScope);
  assert.equal(compiled.accepted, true);
  const [rule] = JSON.parse(Buffer.from(compiled.canonical_hex, "hex")).rules;
  assert.deepEqual(rule.data_scope, ownerDataScope);
  assert.deepEqual(rule.required_features, ["policy-ast-v1", "policy-rbac-v1", "resource-attributes-v1"]);
  const tamperedScope = structuredClone(withDataScope);
  tamperedScope.role_definitions[0].permissions[0].data_scope.scope_digest = `sha256:${"0".repeat(64)}`;
  assertRejected(execute(tamperedScope), "policy_rbac_compile", "integrity_error");
  const undeclaredAttribute = structuredClone(withDataScope);
  undeclaredAttribute.resource_attribute_type_map = {};
  assertRejected(execute(undeclaredAttribute), "policy_rbac_compile", "invalid_request");
  const unsortedProjection = compileRequestRbac({
    role_definitions: [roleDefinition({ permissions: [permission({ field_projection: { fields: ["zeta", "alpha"] }, conditions: null })] })],
  });
  const projected = execute(unsortedProjection);
  assert.deepEqual(JSON.parse(Buffer.from(projected.canonical_hex, "hex")).rules[0].field_projection, { fields: ["alpha", "zeta"] });
  assert.deepEqual(JSON.parse(Buffer.from(projected.canonical_hex, "hex")).rules[0].required_features, ["policy-rbac-v1"]);
});

test("RoleDefinition.permissions keep declaration order in digests while compile still sorts rules", (context) => {
  // Hold the monotonic clock still: this test asserts semantics only. The local 10 ms and
  // aggregate 50 ms deadlines are covered by the injected-clock tests below.
  context.mock.method(performance, "now", () => 0);
  // Only generated x-unordered arrays sort before digesting; permissions is not one of them.
  const permissionDash = permission({ permission_id: "a-z", conditions: null });
  const permissionUnderscore = permission({ permission_id: "a_z", conditions: null });
  assert.equal(
    Buffer.compare(Buffer.from(canonicalize(permissionDash)), Buffer.from(canonicalize(permissionUnderscore))) < 0,
    true,
    "a-z precedes a_z by JCS bytes",
  );
  const reversed = roleDefinition({ permissions: [permissionUnderscore, permissionDash] });
  const forward = roleDefinition({ permissions: [permissionDash, permissionUnderscore] });

  const sourceReversed = execute(sourceRequest({ role_definition: reversed, permission: permissionUnderscore }));
  assert.equal(sourceReversed.accepted, true);
  const sourcePreimage = { permission: permissionUnderscore, role_binding: roleBinding(), role_definition: reversed, scope: callerScope() };
  assert.equal(sourceReversed.canonical_hex, Buffer.from(canonicalize(sourcePreimage)).toString("hex"));
  assert.equal(sourceReversed.digest, domainDigest("omni.foundation.policy-source.v1", sourcePreimage));
  const sourceForward = execute(sourceRequest({ role_definition: forward, permission: permissionUnderscore }));
  assert.equal(sourceForward.accepted, true);
  assert.notEqual(sourceForward.digest, sourceReversed.digest);
  const forwardPreimage = { permission: permissionUnderscore, role_binding: roleBinding(), role_definition: forward, scope: callerScope() };
  assert.equal(sourceForward.canonical_hex, Buffer.from(canonicalize(forwardPreimage)).toString("hex"));

  const inputsReversed = execute(inputsRequest({ inputs: [{ scope: callerScope(), role_definitions: [reversed], role_bindings: [] }] }));
  assert.equal(inputsReversed.accepted, true);
  const inputsPreimage = [{ role_bindings: [], role_definitions: [reversed], scope: callerScope() }];
  assert.equal(inputsReversed.canonical_hex, Buffer.from(canonicalize(inputsPreimage)).toString("hex"));
  const inputsForward = execute(inputsRequest({ inputs: [{ scope: callerScope(), role_definitions: [forward], role_bindings: [] }] }));
  assert.equal(inputsForward.accepted, true);
  assert.notEqual(inputsForward.digest, inputsReversed.digest);

  const compiled = execute(compileRequestRbac({ role_definitions: [reversed], role_bindings: [roleBinding()] }));
  assert.equal(compiled.accepted, true);
  const fragment = JSON.parse(Buffer.from(compiled.canonical_hex, "hex"));
  assert.equal(fragment.rules.length, 2);
  const rulesByJcs = [...fragment.rules].sort((left, right) =>
    Buffer.compare(Buffer.from(canonicalize(left)), Buffer.from(canonicalize(right))));
  assert.deepEqual(fragment.rules, rulesByJcs);
  // rule_id does not depend on the permissions order: the golden ids from the forward vector reappear.
  const golden = JSON.parse(Buffer.from(
    execute(publicVectorRequest(vectorById("policy.rbac.accept.canonical-permission-order"))).canonical_hex,
    "hex",
  ));
  assert.deepEqual(fragment.rules.map((rule) => rule.rule_id).sort(), golden.rules.map((rule) => rule.rule_id).sort());
});

test("S05-03 aggregate budget rejects request_bytes above the limit and a 51 ms elapsed deadline", (context) => {
  const feature = (index, length = 128) => (`f${index.toString(36).padStart(4, "0")}x`).padEnd(length, "x");
  const requestAt = (targetBytes) => {
    const base = bytes(directSourceRequest({ direct_rule: directRule({ required_features: [] }) })).length;
    const remaining = targetBytes - base - 2;
    const full = Math.floor(remaining / 131);
    let last = remaining - 131 * full;
    let ruleIdPad = 0;
    if (last === 0 || last > 128) {
      ruleIdPad = last === 0 ? 3 : last - 128;
      last = 128;
    }
    const features = Array.from({ length: full }, (_, index) => feature(index));
    features.push(feature(full, last));
    return directSourceRequest({ direct_rule: directRule({ rule_id: `direct-allow${"p".repeat(ruleIdPad)}`, required_features: features }) });
  };
  // The byte dimension is isolated with a still clock, as in the instruction-budget test.
  context.mock.method(performance, "now", () => 0);
  const atLimit = requestAt(generatedCatalog.policy_budget_profiles.S05_OPERATION_BUDGET_V1.limits.request_bytes);
  assert.equal(bytes(atLimit).length, 1_048_576);
  assert.equal(validateRequest(atLimit), true);
  const accepted = execute(atLimit);
  assert.equal(accepted.accepted, true, JSON.stringify(accepted));
  assert.equal(validateResult(accepted), true);
  assertRejected(execute(requestAt(1_048_577)), "policy_source_digest", "invalid_request");
  context.mock.restoreAll();

  let clock = 0;
  context.mock.method(performance, "now", () => (clock++ < 2 ? 0 : 51));
  assertRejected(execute(compositionRequest()), "policy_composition_digest", "invalid_request");
  context.mock.restoreAll();
  clock = 0;
  context.mock.method(performance, "now", () => (clock++ < 2 ? 0 : 50));
  assert.equal(execute(compositionRequest()).accepted, true);
});

// ---- S05-04: fragment, bundle and typed validation proof ----

const ACTION_READ = "urn:omni:action:acme.report:read";
const RESOURCE_REPORT = "urn:omni:resource:acme.report:report";
const MANIFEST_DIGEST = `sha256:${"2".repeat(64)}`;
const FRAGMENT_DOMAIN = "omni.foundation.policy-fragment.v1";
const BUNDLE_DOMAIN = "omni.foundation.policy-bundle.v1";
const COMPOSITION_DOMAIN = "omni.foundation.policy-composition.v1";
const MANIFEST_SET_DOMAIN = "omni.foundation.manifest-set.v1";
const RBAC_INPUT_DOMAIN = "omni.foundation.rbac-input.v1";
const RBAC_INPUTS_DOMAIN = "omni.foundation.policy-rbac-inputs.v1";
const SOURCE_DOMAIN = "omni.foundation.policy-source.v1";
const RULE_ID_DOMAIN = "omni.foundation.rbac-rule-id.v1";
const PROOF_DOMAIN = "omni.foundation.policy-provenance-proof.v1";
const DESCRIPTOR_DOMAIN = "omni.foundation.effective-action-descriptor.v1";
const INPUT_WINDOWS = [
  { not_before: "2026-11-25T00:00:00.000Z", valid_until: "2026-11-26T00:00:00.000Z", max_stale_ms: 1000 },
  { not_before: "2026-11-24T00:00:00.000Z", valid_until: "2026-11-27T00:00:00.000Z", max_stale_ms: 3000 },
];
const EFFECTIVE_NOW = "2026-11-25T12:00:00.000Z";

function hex(value) {
  return Buffer.from(canonicalize(value)).toString("hex");
}

function canonicalSort(items) {
  return [...items].sort((left, right) => Buffer.compare(Buffer.from(canonicalize(left)), Buffer.from(canonicalize(right))));
}

function sealDescriptor(descriptor) {
  const body = Object.fromEntries(Object.entries(descriptor).filter(([key]) => key !== "action_descriptor_digest"));
  return { ...structuredClone(descriptor), action_descriptor_digest: domainDigest(DESCRIPTOR_DOMAIN, body) };
}

// S05-03 policy_source_digest digests the normalized DIRECT rule, so an omitted
// module_ids is sealed as the explicit empty list.
function sealDirectRule(rule) {
  return {
    ...structuredClone(rule),
    source_digest: domainDigest(SOURCE_DOMAIN, {
      direct_rule: { ...rule, module_ids: rule.module_ids ?? [], source_digest: null },
      scope: rule.source_scope,
    }),
  };
}

// An S05-04 DIRECT rule without conditions, DataScope or approval derives an
// empty required_features set; module_ids is deliberately omitted so every
// accepted canonical form proves the explicit [] normalization.
function fragmentRule(overrides = {}) {
  return sealDirectRule(directRule({
    rule_id: "direct-global",
    actions: [ACTION_READ],
    resource_types: [RESOURCE_REPORT],
    conditions: null,
    data_scope: null,
    field_projection: null,
    required_features: [],
    ...overrides,
  }));
}

const descriptor = (overrides = {}) => sealDescriptor({ ...structuredClone(policyVectors.values.ea), ...overrides });
const criticalDescriptor = (overrides = {}) => sealDescriptor({ ...structuredClone(policyVectors.values.ea_crit), ...overrides });
const fragment = (scope, rules, effectiveActions = []) => ({ scope, policy_revision: "1", rules, effective_actions: effectiveActions });
const rbacInput = (scope) => ({ scope, role_definitions: [roleDefinition({ scope })], role_bindings: [roleBinding({ scope })] });
const fragmentRequest = (value) => ({ operation: "policy_fragment_digest", value });

function fragmentDigestOf(value) {
  const result = execute(fragmentRequest(value));
  assert.equal(result.accepted, true, JSON.stringify(result));
  return result.digest;
}

function dependency(scope, fragmentValue, input) {
  return {
    scope,
    revision: "1",
    digest: fragmentDigestOf(fragmentValue),
    rbac_input_digest: domainDigest(RBAC_INPUT_DOMAIN, { role_bindings: input.role_bindings, role_definitions: input.role_definitions }),
  };
}

// The S05-03 compiler markers of the fixture's ROLE_BINDING rule and the
// features the whole compiled fixture bundle requires.
const RBAC_RULE_FEATURES = ["policy-ast-v1", "policy-rbac-v1"];
const FIXTURE_FEATURES = ["approval-grant-v1", ...RBAC_RULE_FEATURES];

function ruleSourceFeatures(conditions, dataScope) {
  const features = new Set();
  const visit = (value) => {
    if (value.kind === "ATTR") {
      if (value.source === "RESOURCE_ATTRIBUTE") features.add("resource-attributes-v1");
      if (value.source === "RESOURCE_INSTANCE") features.add("resource-instance-digest-v1");
      return;
    }
    if (Array.isArray(value.args)) value.args.forEach(visit);
  };
  if (conditions !== null) visit(conditions);
  if (dataScope !== null) visit(dataScope.expression);
  return features;
}

// The CALLER rule follows the S05-03 ROLE_BINDING formulas, including the
// compiler markers, so the same fixture serves compile and provenance validation.
function rbacRule(binding, role, permissionValue) {
  const scope = binding.scope;
  const identity = {
    scope_key: scope.scope_key,
    role_binding_id: binding.role_binding_id,
    role_binding_revision: binding.role_binding_revision,
    role_id: binding.role_id,
    role_definition_revision: binding.role_definition_revision,
    permission_id: permissionValue.permission_id,
  };
  const requiredFeatures = new Set(["policy-rbac-v1"]);
  if (permissionValue.conditions !== null || permissionValue.data_scope !== null) requiredFeatures.add("policy-ast-v1");
  if (permissionValue.data_scope !== null) {
    for (const feature of permissionValue.data_scope.required_features) requiredFeatures.add(feature);
  }
  for (const feature of ruleSourceFeatures(permissionValue.conditions, permissionValue.data_scope)) {
    requiredFeatures.add(feature);
  }
  return {
    actions: permissionValue.actions,
    approval_template_id: null,
    approval_template_revision: null,
    conditions: permissionValue.conditions,
    data_scope: permissionValue.data_scope,
    effect: "ALLOW",
    expires_at: null,
    field_projection: permissionValue.field_projection,
    module_ids: [],
    not_before: null,
    principal_selector: structuredClone(binding.principal_selector),
    required_features: canonicalSort([...requiredFeatures]),
    resource_types: permissionValue.resource_types,
    rule_id: `rb-${domainDigest(RULE_ID_DOMAIN, identity).slice("sha256:".length)}`,
    rule_origin: "ROLE_BINDING",
    rule_revision: binding.role_binding_revision,
    source_digest: domainDigest(SOURCE_DOMAIN, { permission: permissionValue, role_binding: binding, role_definition: role, scope }),
    source_permission_id: permissionValue.permission_id,
    source_revision: binding.role_binding_revision,
    source_role_binding_id: binding.role_binding_id,
    source_role_binding_revision: binding.role_binding_revision,
    source_role_definition_revision: role.role_revision,
    source_scope: scope,
  };
}

function compileFixture() {
  const scopes = [globalScope(), tenantScopeValue(), callerScope()];
  const inputs = scopes.map((scope) => rbacInput(scope));
  const rules = scopes.map((scope, index) => fragmentRule({ rule_id: `direct-${index}`, source_scope: scope }));
  rules[2] = rbacRule(inputs[2].role_bindings[0], inputs[2].role_definitions[0], permission());
  // GLOBAL and CALLER describe the same action with the same approval binding;
  // the merge promotes the CALLER category and keeps the GLOBAL staleness.
  const descriptors = [[criticalDescriptor({ declared_category: "LOCAL_WRITE", effective_category: "LOCAL_WRITE", effective_max_stale_ms: 1000 })], [], [criticalDescriptor({ effective_max_stale_ms: 5000 })]];
  const fragments = scopes.map((scope, index) => fragment(scope, [rules[index]], descriptors[index]));
  const dependencies = scopes.map((scope, index) => dependency(scope, fragments[index], inputs[index]));
  return {
    operation: "policy_bundle_compile",
    value: {
      schema: "omni.foundation.policy-compile-input.v1",
      contract_version: "1.0",
      bundle_id: "bundle-s05",
      scope: callerScope(),
      policy_revision: "1",
      created_at: "2026-11-25T00:00:00.000Z",
      not_before: "2026-11-25T00:00:00.000Z",
      valid_until: "2026-11-26T00:00:00.000Z",
      max_stale_ms: 1000,
      rbac_compiler_owner: "foundation",
      rbac_compiler_version: "rbac-to-policy.v1",
      rbac_compiler_revision: "1",
      fragments,
      policy_dependencies: dependencies,
      rbac_inputs: inputs,
      input_windows: structuredClone(INPUT_WINDOWS),
      manifest_actions: { [ACTION_READ]: MANIFEST_DIGEST },
      resource_attribute_types: [RESOURCE_REPORT],
      resource_attribute_type_map: {},
      content_signatures: ["A.B.C"],
      effective_now: EFFECTIVE_NOW,
    },
  };
}

// Independent expected bundle: the merge promotes the CALLER critical descriptor
// (highest category) with the GLOBAL staleness (minimum), and every rule gains
// module_ids: [] before any digest.
function expectedBundle(fixture) {
  const { value } = fixture;
  const scope = value.scope;
  const merged = sealDescriptor({ ...criticalDescriptor(), effective_max_stale_ms: 1000 });
  const rules = canonicalSort(value.fragments.flatMap((item) => item.rules.map((rule) => ({ ...rule, module_ids: [] }))));
  const bundle = {
    schema: "omni.foundation.policy-bundle.v1",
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
    rbac_input_digest: domainDigest(RBAC_INPUTS_DOMAIN, value.rbac_inputs.map((input) => ({
      role_bindings: canonicalSort(input.role_bindings),
      role_definitions: canonicalSort(input.role_definitions),
      scope: input.scope,
    }))),
    policy_dependencies: value.policy_dependencies,
    composition_digest: domainDigest(COMPOSITION_DOMAIN, {
      policy_dependencies: value.policy_dependencies,
      rbac_compiler_owner: value.rbac_compiler_owner,
      rbac_compiler_revision: value.rbac_compiler_revision,
      rbac_compiler_version: value.rbac_compiler_version,
      scope,
    }),
    rules,
    effective_actions: [merged],
    required_features: [...FIXTURE_FEATURES],
    manifest_set_digest: domainDigest(MANIFEST_SET_DOMAIN, [{ manifest_digest: MANIFEST_DIGEST, action: ACTION_READ }]),
    content_signatures: value.content_signatures,
  };
  // The content digest preimage excludes content_signatures.
  const { content_signatures, ...contentBody } = bundle;
  return { ...bundle, content_digest: domainDigest(BUNDLE_DOMAIN, contentBody) };
}

function provenanceFixture(fixture, bundle, overrides = {}) {
  const { value } = fixture;
  return {
    operation: "policy_bundle_provenance_validate",
    value: {
      schema: "omni.foundation.policy-bundle-validation-context.v1",
      contract_version: "1.0",
      available_features: [...FIXTURE_FEATURES],
      bundle: structuredClone(bundle),
      fragments: structuredClone(value.fragments),
      rbac_inputs: structuredClone(value.rbac_inputs),
      input_windows: structuredClone(INPUT_WINDOWS),
      manifest_actions: { [ACTION_READ]: MANIFEST_DIGEST },
      resource_attribute_types: [RESOURCE_REPORT],
      resource_attribute_type_map: {},
      effective_now: EFFECTIVE_NOW,
      ...overrides,
    },
  };
}

test("S05-04 policy_fragment_digest accepts catalog-closed fragments with an exact independent digest", (context) => {
  context.mock.method(performance, "now", () => 0);
  const rule = fragmentRule();
  const withScope = fragmentRule({
    rule_id: "direct-owner",
    data_scope: ownerScope(),
    required_features: ["resource-attributes-v1"],
  });
  const value = fragment(callerScope(), [withScope, rule], [descriptor()]);
  assert.equal(validateRequest(fragmentRequest(value)), true);
  const expected = {
    scope: callerScope(),
    policy_revision: "1",
    rules: canonicalSort([{ ...rule, module_ids: [] }, { ...withScope, module_ids: [] }]),
    effective_actions: [descriptor()],
  };
  const result = execute(fragmentRequest(value));
  assert.equal(result.accepted, true, JSON.stringify(result));
  assert.equal(result.operation, "policy_fragment_digest");
  assert.equal(result.error_code, null);
  assert.equal(result.proof_kind, null);
  assert.equal(result.provenance_proof, null);
  assert.equal(result.canonical_hex, hex(expected));
  assert.equal(result.digest, domainDigest(FRAGMENT_DOMAIN, expected));
  assert.equal(result.digest, `sha256:${sha256Hex(Buffer.concat([Buffer.from(`${FRAGMENT_DOMAIN}\u0000`), Buffer.from(canonicalize(expected))]))}`);
  assert.equal(validateResult(result), true);
  // Without a request type map the DataScope scope_digest is not verified; the
  // attribute stays UNBOUND and only catalog membership and closure apply.
  const unverifiedScope = fragment(callerScope(), [{ ...withScope, data_scope: { ...ownerScope(), scope_digest: `sha256:${"0".repeat(64)}` } }]);
  assert.equal(execute(fragmentRequest(unverifiedScope)).accepted, true);
  const unsortedOwner = fragment(callerScope(), [{ ...withScope, data_scope: { ...ownerScope(), required_features: [] } }]);
  assertRejected(execute(fragmentRequest(unsortedOwner)), "policy_fragment_digest", "integrity_error");
});

test("S05-04 rule feature closure mirrors the S05-03 compiler markers per rule origin", (context) => {
  context.mock.method(performance, "now", () => 0);
  // The compiler marks every ROLE_BINDING rule with policy-rbac-v1 and adds
  // policy-ast-v1 (plus the DataScope features) when the permission carries an
  // AST. A compiled rule from these permission shapes passes closure exactly
  // as produced, including condition and DataScope source features, a DIRECT
  // rule still derives neither marker, and an unknown name stays
  // invalid_request.
  const compiledRule = (mutate) => {
    const request = compileRequestRbac();
    mutate(request, request.role_definitions[0].permissions[0]);
    const result = execute(request);
    assert.equal(result.accepted, true, JSON.stringify(result));
    return JSON.parse(Buffer.from(result.canonical_hex, "hex")).rules[0];
  };
  const fragmentDigest = (rule) => execute(fragmentRequest(fragment(rule.source_scope, [rule], [descriptor()])));
  const plain = compiledRule((request, permissionValue) => { permissionValue.conditions = null; });
  const conditioned = compiledRule(() => {});
  const withScope = compiledRule((request, permissionValue) => {
    permissionValue.conditions = null;
    permissionValue.data_scope = ownerScope();
    request.resource_attribute_type_map = { owner_id: "STRING" };
  });
  assert.deepEqual(plain.required_features, ["policy-rbac-v1"]);
  assert.deepEqual(conditioned.required_features, ["policy-ast-v1", "policy-rbac-v1"]);
  assert.deepEqual(withScope.required_features, ["policy-ast-v1", "policy-rbac-v1", "resource-attributes-v1"]);
  for (const rule of [plain, conditioned, withScope]) {
    assert.equal(fragmentDigest(rule).accepted, true, JSON.stringify(rule.required_features));
  }
  // Dropping any marker the compiler wrote is an integrity error.
  for (const incomplete of [["policy-ast-v1"], ["policy-rbac-v1"], []]) {
    assertRejected(fragmentDigest({ ...structuredClone(conditioned), required_features: incomplete }), "policy_fragment_digest", "integrity_error");
  }
  assertRejected(fragmentDigest({ ...structuredClone(withScope), required_features: ["policy-ast-v1", "policy-rbac-v1"] }), "policy_fragment_digest", "integrity_error");
  // DIRECT rules keep their semantics: neither marker is derived for them.
  assert.equal(execute(fragmentRequest(fragment(callerScope(), [fragmentRule()]))).accepted, true);
  for (const declared of [["policy-rbac-v1"], ["policy-ast-v1"], ["policy-ast-v1", "policy-rbac-v1"]]) {
    assertRejected(execute(fragmentRequest(fragment(callerScope(), [fragmentRule({ required_features: declared })]))), "policy_fragment_digest", "integrity_error");
  }
  // An unknown name is invalid_request even when the markers are missing too.
  assertRejected(fragmentDigest({ ...structuredClone(conditioned), required_features: ["future-unsafe-v1"] }), "policy_fragment_digest", "invalid_request");
});

test("S05-04 ROLE_BINDING compiler and closure derive the same source features (OP451)", () => {
  const attributeFeature = "resource-attributes-v1";
  const instanceFeature = "resource-instance-digest-v1";
  const attribute = { kind: "ATTR", name: "owner_id", source: "RESOURCE_ATTRIBUTE" };
  const instance = { kind: "ATTR", name: "digest", source: "RESOURCE_INSTANCE" };
  const attributeExpression = { op: "EQ", args: [structuredClone(attribute), { kind: "LITERAL", type: "STRING", value: "u1" }] };
  const instanceExpression = { op: "EQ", args: [structuredClone(instance), { kind: "LITERAL", type: "STRING", value: `sha256:${"1".repeat(64)}` }] };
  const nestedExpression = { op: "AND", args: [structuredClone(instanceExpression), structuredClone(attributeExpression)] };
  const scopeFor = (expression, features) => sealedDataScope({
    ...ownerScope(),
    scope_id: "scope-test",
    expression: structuredClone(expression),
    required_features: [...features],
  });
  const cases = [
    ["attribute-only", attributeExpression, null, { owner_id: "STRING" }, ["policy-ast-v1", "policy-rbac-v1", attributeFeature]],
    ["instance-only", instanceExpression, null, {}, ["policy-ast-v1", "policy-rbac-v1", instanceFeature]],
    ["nested-mixed", nestedExpression, null, { owner_id: "STRING" }, ["policy-ast-v1", "policy-rbac-v1", attributeFeature, instanceFeature]],
    ["scope-other-source", attributeExpression, scopeFor(instanceExpression, [instanceFeature]), { owner_id: "STRING" }, ["policy-ast-v1", "policy-rbac-v1", attributeFeature, instanceFeature]],
    ["scope-same-source-dedup", attributeExpression, scopeFor(attributeExpression, [attributeFeature]), { owner_id: "STRING" }, ["policy-ast-v1", "policy-rbac-v1", attributeFeature]],
  ];

  const compiledCases = new Map();
  for (const [name, conditions, dataScope, typeMap, expected] of cases) {
    const request = compileRequestRbac({ resource_attribute_type_map: structuredClone(typeMap) });
    const permissionValue = request.role_definitions[0].permissions[0];
    permissionValue.conditions = structuredClone(conditions);
    permissionValue.data_scope = structuredClone(dataScope);
    const compiled = execute(request);
    assert.equal(compiled.accepted, true, `${name}: ${JSON.stringify(compiled)}`);
    const rule = JSON.parse(Buffer.from(compiled.canonical_hex, "hex")).rules[0];
    assert.deepEqual(rule.required_features, expected, name);
    assert.deepEqual(rule.required_features, [...new Set(rule.required_features)].sort(), name);

    const closed = execute(fragmentRequest(fragment(rule.source_scope, [rule], [descriptor()])));
    assert.equal(closed.accepted, true, `${name}: ${JSON.stringify(closed)}`);
    for (const sourceFeature of [attributeFeature, instanceFeature]) {
      if (!expected.includes(sourceFeature)) continue;
      const damaged = structuredClone(rule);
      damaged.required_features = expected.filter((feature) => feature !== sourceFeature);
      assertRejected(
        execute(fragmentRequest(fragment(rule.source_scope, [damaged], [descriptor()]))),
        "policy_fragment_digest",
        "integrity_error",
      );
    }
    compiledCases.set(name, { rule, typeMap });
  }

  const unknown = structuredClone(compiledCases.get("attribute-only").rule);
  unknown.required_features = ["future-unsafe-v1"];
  assertRejected(
    execute(fragmentRequest(fragment(unknown.source_scope, [unknown], [descriptor()]))),
    "policy_fragment_digest",
    "invalid_request",
  );

  for (const [name, removedFeatures] of [
    ["nested-mixed", [attributeFeature, instanceFeature]],
    ["scope-other-source", [attributeFeature]],
  ]) {
    const { rule, typeMap } = compiledCases.get(name);
    const fixture = compileFixture();
    const value = fixture.value;
    const callerInput = value.rbac_inputs[2];
    const permissionValue = callerInput.role_definitions[0].permissions[0];
    permissionValue.conditions = structuredClone(rule.conditions);
    permissionValue.data_scope = structuredClone(rule.data_scope);
    value.resource_attribute_type_map = structuredClone(typeMap);
    const bundleRule = rbacRule(callerInput.role_bindings[0], callerInput.role_definitions[0], permissionValue);
    assert.deepEqual(bundleRule.required_features, rule.required_features, name);
    value.fragments[2].rules = [bundleRule];
    value.policy_dependencies[2].digest = fragmentDigestOf(value.fragments[2]);
    value.policy_dependencies[2].rbac_input_digest = domainDigest(RBAC_INPUT_DOMAIN, {
      role_bindings: callerInput.role_bindings,
      role_definitions: callerInput.role_definitions,
    });

    const compiled = execute(fixture);
    assert.equal(compiled.accepted, true, `${name}: ${JSON.stringify(compiled)}`);
    const bundle = JSON.parse(Buffer.from(compiled.canonical_hex, "hex"));
    assert.equal(rule.required_features.every((feature) => bundle.required_features.includes(feature)), true, name);
    const selfValidated = execute({ operation: "policy_bundle_self_validate", value: bundle });
    assert.equal(selfValidated.accepted, true, `${name}: ${JSON.stringify(selfValidated)}`);

    const damaged = structuredClone(bundle);
    const damagedRule = damaged.rules.find((candidate) => candidate.rule_id === bundleRule.rule_id);
    damagedRule.required_features = damagedRule.required_features.filter((feature) => !removedFeatures.includes(feature));
    const resealed = resealBundle(damaged);
    assertRejected(
      execute({ operation: "policy_bundle_self_validate", value: resealed }),
      "policy_bundle_self_validate",
      "integrity_error",
    );
  }
});

test("S05-04 frozen fragment and compile vectors stay golden through the public entry", (context) => {
  context.mock.method(performance, "now", () => 0);
  // The frozen vectors carry S05-03 ROLE_BINDING rules whose compiler markers
  // are catalog features, so every golden outcome is reachable.
  // policy.bundle.reject-resource-types-unknown keeps its frozen request; its
  // golden was changed from integrity_error to invalid_request by the user
  // decision of 2026-12-06, matching the S05-04 classification of a
  // resource_attribute_types list that omits a used type (pinned by the
  // type-map test below).
  const vectorIds = [
    "policy.fragment.accept.digest",
    "policy.fragment.reject-duplicate-identical",
    "policy.fragment.reject-duplicate-conflict",
    "policy.bundle.accept.compile",
    "policy.bundle.reject-window",
    "policy.bundle.reject-dependency-digest",
    "policy.bundle.reject-rbac-digest",
    "policy.bundle.reject-cross-scope",
    "policy.bundle.reject-missing-resource-types",
    "policy.bundle.reject-resource-types-unknown",
    "policy.bundle.reject-resource-types-null",
    "policy.bundle.reject-resource-types-object",
    "policy.bundle.reject-resource-types-string",
    "policy.bundle.reject-resource-types-duplicate",
  ];
  for (const vectorId of vectorIds) {
    const vector = vectorById(vectorId);
    const { value_ref: valueRef, mutations } = vector.input;
    const value = applyMutations(valueRef ? policyVectors.values[valueRef] : vector.input.value, mutations);
    if (vector.operation !== "policy_fragment_digest") {
      value.effective_now ??= EFFECTIVE_NOW;
      value.resource_attribute_type_map ??= {};
    }
    const result = execute({ operation: vector.operation, value });
    assert.equal(result.accepted, vector.expected.accepted, vectorId);
    assert.equal(result.error_code, vector.expected.error_code, vectorId);
    if (vector.expected.accepted) {
      assert.equal(result.digest, vector.expected.digest, vectorId);
      assert.equal(result.canonical_hex, vector.expected.canonical_hex, vectorId);
    } else {
      assertRejected(result, vector.operation, vector.expected.error_code);
    }
  }
});

test("S05-04 policy_fragment_digest rejects duplicate and conflicting identities before rule closure", (context) => {
  context.mock.method(performance, "now", () => 0);
  const rule = fragmentRule();
  const duplicate = fragment(callerScope(), [rule, structuredClone(rule)]);
  assert.equal(validateRequest(fragmentRequest(duplicate)), true);
  assertRejected(execute(fragmentRequest(duplicate)), "policy_fragment_digest", "invalid_request");
  const conflicting = fragment(callerScope(), [rule, fragmentRule({ effect: "DENY" })]);
  assertRejected(execute(fragmentRequest(conflicting)), "policy_fragment_digest", "invalid_request");
  // A duplicate identity stays invalid_request even when a body also fails closure.
  const unsoundDuplicate = fragment(callerScope(), [rule, { ...structuredClone(rule), required_features: ["approval-grant-v1"] }]);
  assertRejected(execute(fragmentRequest(unsoundDuplicate)), "policy_fragment_digest", "invalid_request");
  // An unknown rule feature is invalid_request; a catalog feature that the rule
  // semantics do not derive (including the S05-03 compiler markers, which a
  // DIRECT rule never derives) is integrity_error.
  assertRejected(
    execute(fragmentRequest(fragment(callerScope(), [fragmentRule({ required_features: ["future-unsafe-v1"] })]))),
    "policy_fragment_digest",
    "invalid_request",
  );
  for (const declared of [["policy-rbac-v1"], ["policy-ast-v1"]]) {
    assertRejected(
      execute(fragmentRequest(fragment(callerScope(), [fragmentRule({ required_features: declared })]))),
      "policy_fragment_digest",
      "integrity_error",
    );
  }
  assertRejected(
    execute(fragmentRequest(fragment(callerScope(), [fragmentRule({ required_features: ["approval-grant-v1"] })]))),
    "policy_fragment_digest",
    "integrity_error",
  );
  const duplicateDescriptor = fragment(callerScope(), [rule], [descriptor(), descriptor()]);
  assertRejected(execute(fragmentRequest(duplicateDescriptor)), "policy_fragment_digest", "invalid_request");
  // Duplicate action identities outrank descriptor digest drift (S05-03 precedent).
  const unsoundActionDuplicate = descriptor();
  unsoundActionDuplicate.action_descriptor_digest = `sha256:${"f".repeat(64)}`;
  assertRejected(execute(fragmentRequest(fragment(callerScope(), [rule], [unsoundActionDuplicate, structuredClone(unsoundActionDuplicate)]))), "policy_fragment_digest", "invalid_request");
  const tampered = descriptor();
  tampered.action_descriptor_digest = `sha256:${"f".repeat(64)}`;
  assertRejected(execute(fragmentRequest(fragment(callerScope(), [rule], [tampered]))), "policy_fragment_digest", "integrity_error");
  const sourceKeyDrift = fragment(callerScope(), [fragmentRule({ source_scope: { ...callerScope(), scope_key: "caller:acme:other" } })]);
  assertRejected(execute(fragmentRequest(sourceKeyDrift)), "policy_fragment_digest", "invalid_request");
  assertRejected(
    execute(fragmentRequest(fragment({ ...callerScope(), scope_key: "caller:acme:other" }, [rule]))),
    "policy_fragment_digest",
    "invalid_request",
  );
});

test("S05-04 policy_bundle_compile returns the exact merged bundle digest and validates the input window", (context) => {
  context.mock.method(performance, "now", () => 0);
  const fixture = compileFixture();
  assert.equal(validateRequest(fixture), true, JSON.stringify(validateRequest.errors));
  const expected = expectedBundle(fixture);
  const result = execute(fixture);
  assert.equal(result.accepted, true, JSON.stringify(result));
  assert.equal(result.operation, "policy_bundle_compile");
  assert.equal(result.proof_kind, null);
  assert.equal(result.provenance_proof, null);
  assert.equal(result.canonical_hex, hex(expected));
  assert.equal(result.digest, expected.content_digest);
  assert.equal(JSON.parse(Buffer.from(result.canonical_hex, "hex")).content_digest, expected.content_digest);
  assert.equal(JSON.parse(Buffer.from(result.canonical_hex, "hex")).rules[2].module_ids.length, 0);
  assert.equal(validateResult(result), true);
  // The compiled bundle is self-contained: its own bytes pass self validation.
  const self = execute({ operation: "policy_bundle_self_validate", value: JSON.parse(Buffer.from(result.canonical_hex, "hex")) });
  assert.equal(self.accepted, true, JSON.stringify(self));
  assert.equal(self.proof_kind, "SELF_ONLY");
  assert.equal(self.canonical_hex, result.canonical_hex);
  assert.equal(self.digest, result.digest);

  const windowDrift = compileFixture();
  windowDrift.value.valid_until = "2026-11-27T00:00:00.000Z";
  assertRejected(execute(windowDrift), "policy_bundle_compile", "invalid_request");
  const staleWindow = compileFixture();
  staleWindow.value.input_windows = [{ not_before: "2026-11-25T00:00:00.000Z", valid_until: "2026-11-25T00:00:00.000Z", max_stale_ms: 1000 }];
  assertRejected(execute(staleWindow), "policy_bundle_compile", "invalid_request");
  const staleMax = compileFixture();
  staleMax.value.max_stale_ms = 1001;
  assertRejected(execute(staleMax), "policy_bundle_compile", "invalid_request");
});

test("S05-04 policy_bundle_compile rejects dependency, RBAC and cross-scope integrity drift", (context) => {
  context.mock.method(performance, "now", () => 0);
  const at = (path, mutate) => {
    const fixture = compileFixture();
    let target = fixture.value;
    for (const key of path.slice(0, -1)) target = target[key];
    mutate(target, path.at(-1));
    return fixture;
  };
  assertRejected(execute(at(["policy_dependencies", 2, "digest"], (target, key) => { target[key] = `sha256:${"0".repeat(64)}`; })), "policy_bundle_compile", "integrity_error");
  assertRejected(execute(at(["policy_dependencies", 1, "rbac_input_digest"], (target, key) => { target[key] = `sha256:${"0".repeat(64)}`; })), "policy_bundle_compile", "integrity_error");
  assertRejected(execute(at(["policy_dependencies", 0, "revision"], (target, key) => { target[key] = "2"; })), "policy_bundle_compile", "integrity_error");
  // A cross-scope RoleDefinition is an integrity error that outranks a stale effective_now.
  const crossScope = at(["rbac_inputs", 1, "role_definitions", 0, "scope"], (target, key) => { target[key] = { ...callerScope(), scope_key: "caller:other:portal", caller_id: "other" }; });
  crossScope.value.effective_now = "2026-12-01T00:00:00.000Z";
  assertRejected(execute(crossScope), "policy_bundle_compile", "integrity_error");
  assertRejected(execute(at(["rbac_inputs", 1, "role_definitions", 0, "scope"], (target, key) => { target[key] = globalScope(); })), "policy_bundle_compile", "integrity_error");
  assertRejected(execute(at(["rbac_inputs", 2, "role_bindings", 0, "role_definition_revision"], (target, key) => { target[key] = "2"; })), "policy_bundle_compile", "invalid_request");
  // The target scope must carry every dependency layer below it, strictly ordered.
  const missingLayer = compileFixture();
  missingLayer.value.policy_dependencies = missingLayer.value.policy_dependencies.slice(1);
  missingLayer.value.fragments = missingLayer.value.fragments.slice(1);
  missingLayer.value.rbac_inputs = missingLayer.value.rbac_inputs.slice(1);
  assertRejected(execute(missingLayer), "policy_bundle_compile", "integrity_error");
  const swappedLayers = compileFixture();
  [swappedLayers.value.policy_dependencies[1], swappedLayers.value.policy_dependencies[2]] = [swappedLayers.value.policy_dependencies[2], swappedLayers.value.policy_dependencies[1]];
  [swappedLayers.value.fragments[1], swappedLayers.value.fragments[2]] = [swappedLayers.value.fragments[2], swappedLayers.value.fragments[1]];
  [swappedLayers.value.rbac_inputs[1], swappedLayers.value.rbac_inputs[2]] = [swappedLayers.value.rbac_inputs[2], swappedLayers.value.rbac_inputs[1]];
  assertRejected(execute(swappedLayers), "policy_bundle_compile", "integrity_error");
  const scopeKeyDrift = compileFixture();
  scopeKeyDrift.value.scope = { ...callerScope(), scope_key: "caller:acme:other" };
  assertRejected(execute(scopeKeyDrift), "policy_bundle_compile", "invalid_request");
});

test("S05-04 policy_bundle_compile enforces rule identity, source scopes, type maps and manifest mappings", (context) => {
  context.mock.method(performance, "now", () => 0);
  // A byte-identical rule in two fragments is a structural duplicate; one
  // identity with two bodies is an integrity error.
  const identityClash = compileFixture();
  identityClash.value.fragments[1].rules = [fragmentRule({ rule_id: "direct-0", source_scope: globalScope() })];
  identityClash.value.policy_dependencies[1].digest = fragmentDigestOf(identityClash.value.fragments[1]);
  assertRejected(execute(identityClash), "policy_bundle_compile", "invalid_request");
  const identityConflict = compileFixture();
  identityConflict.value.fragments[1].rules = [fragmentRule({ rule_id: "direct-0", source_scope: globalScope(), effect: "DENY" })];
  identityConflict.value.policy_dependencies[1].digest = fragmentDigestOf(identityConflict.value.fragments[1]);
  assertRejected(execute(identityConflict), "policy_bundle_compile", "integrity_error");
  const foreignScope = compileFixture();
  foreignScope.value.fragments[0].rules = [fragmentRule({ rule_id: "direct-foreign", source_scope: { ...callerScope(), tenant_id: "other", scope_key: "caller:other:portal" } })];
  foreignScope.value.policy_dependencies[0].digest = fragmentDigestOf(foreignScope.value.fragments[0]);
  assertRejected(execute(foreignScope), "policy_bundle_compile", "integrity_error");
  // An unknown rule feature is invalid_request before any digest work.
  const unknownFeature = compileFixture();
  unknownFeature.value.fragments[0].rules = [fragmentRule({ rule_id: "direct-0", source_scope: globalScope(), required_features: ["future-unsafe-v1"] })];
  unknownFeature.value.policy_dependencies[0].digest = `sha256:${"0".repeat(64)}`;
  unknownFeature.value.effective_now = "2026-12-01T00:00:00.000Z";
  assertRejected(execute(unknownFeature), "policy_bundle_compile", "invalid_request");
  // Missing resource types and attribute names are invalid_request; unused
  // declarations are integrity_error, and both outrank a stale effective_now.
  const missingType = compileFixture();
  missingType.value.resource_attribute_types = ["urn:omni:resource:acme.report:other"];
  missingType.value.effective_now = "2026-12-01T00:00:00.000Z";
  assertRejected(execute(missingType), "policy_bundle_compile", "invalid_request");
  const unknownType = compileFixture();
  unknownType.value.resource_attribute_types = [RESOURCE_REPORT, "urn:omni:resource:acme.report:other"];
  unknownType.value.effective_now = "2026-12-01T00:00:00.000Z";
  assertRejected(execute(unknownType), "policy_bundle_compile", "integrity_error");
  const unknownName = compileFixture();
  unknownName.value.resource_attribute_type_map = { owner_id: "STRING" };
  assertRejected(execute(unknownName), "policy_bundle_compile", "integrity_error");
  const ownerFragment = compileFixture();
  ownerFragment.value.fragments[0].rules = [fragmentRule({ rule_id: "direct-0", source_scope: globalScope(), data_scope: ownerScope(), required_features: ["resource-attributes-v1"] })];
  ownerFragment.value.policy_dependencies[0].digest = fragmentDigestOf(ownerFragment.value.fragments[0]);
  ownerFragment.value.resource_attribute_type_map = { owner_id: "STRING" };
  assert.equal(execute(ownerFragment).accepted, true);
  const missingName = structuredClone(ownerFragment);
  missingName.value.resource_attribute_type_map = {};
  assertRejected(execute(missingName), "policy_bundle_compile", "invalid_request");
  const unverifiedScope = structuredClone(ownerFragment);
  unverifiedScope.value.fragments[0].rules[0].data_scope = { ...ownerScope(), scope_digest: `sha256:${"0".repeat(64)}` };
  unverifiedScope.value.policy_dependencies[0].digest = fragmentDigestOf(unverifiedScope.value.fragments[0]);
  assertRejected(execute(unverifiedScope), "policy_bundle_compile", "integrity_error");
  // External manifest_actions must equal the merged action mapping exactly.
  const extraManifest = compileFixture();
  extraManifest.value.manifest_actions = { ...extraManifest.value.manifest_actions, "urn:omni:action:acme.report:export": MANIFEST_DIGEST };
  assertRejected(execute(extraManifest), "policy_bundle_compile", "integrity_error");
  const manifestDrift = compileFixture();
  manifestDrift.value.manifest_actions = { [ACTION_READ]: `sha256:${"3".repeat(64)}` };
  assertRejected(execute(manifestDrift), "policy_bundle_compile", "integrity_error");
  // Conflicting Manifest or approval bindings for one action cannot merge.
  const conflictingMerge = compileFixture();
  conflictingMerge.value.fragments[2].effective_actions = [criticalDescriptor({ effective_max_stale_ms: 5000, manifest_digest: `sha256:${"3".repeat(64)}` })];
  assertRejected(execute(conflictingMerge), "policy_bundle_compile", "integrity_error");
  // A rule action without a descriptor is an integrity error.
  const orphanAction = compileFixture();
  orphanAction.value.fragments[1].rules = [fragmentRule({ rule_id: "direct-1", source_scope: tenantScopeValue(), actions: ["urn:omni:action:acme.report:export"] })];
  orphanAction.value.policy_dependencies[1].digest = fragmentDigestOf(orphanAction.value.fragments[1]);
  orphanAction.value.manifest_actions = { ...orphanAction.value.manifest_actions, "urn:omni:action:acme.report:export": MANIFEST_DIGEST };
  assertRejected(execute(orphanAction), "policy_bundle_compile", "integrity_error");
});

test("S05-04 policy_bundle_compile time window: stale at the boundary and invalid over stale", (context) => {
  context.mock.method(performance, "now", () => 0);
  const stale = compileFixture();
  stale.value.effective_now = "2026-11-26T00:00:00.000Z";
  assertRejected(execute(stale), "policy_bundle_compile", "snapshot_stale");
  const notYet = compileFixture();
  notYet.value.effective_now = "2026-11-24T23:59:59.999Z";
  assertRejected(execute(notYet), "policy_bundle_compile", "snapshot_stale");
  const atStart = compileFixture();
  atStart.value.effective_now = "2026-11-25T00:00:00.000Z";
  assert.equal(execute(atStart).accepted, true);
  const missingNow = compileFixture();
  delete missingNow.value.effective_now;
  assertRejected(execute(missingNow), "policy_bundle_compile", "invalid_request");
  const windowOverStale = compileFixture();
  windowOverStale.value.valid_until = "2026-11-27T00:00:00.000Z";
  windowOverStale.value.effective_now = "2026-12-01T00:00:00.000Z";
  assertRejected(execute(windowOverStale), "policy_bundle_compile", "invalid_request");
  // A rule window outside the bundle is integrity_error and outranks staleness.
  const ruleWindow = compileFixture();
  ruleWindow.value.fragments[1].rules = [fragmentRule({ rule_id: "direct-1", source_scope: tenantScopeValue(), expires_at: "2026-11-27T00:00:00.000Z" })];
  ruleWindow.value.policy_dependencies[1].digest = fragmentDigestOf(ruleWindow.value.fragments[1]);
  ruleWindow.value.effective_now = "2026-12-01T00:00:00.000Z";
  assertRejected(execute(ruleWindow), "policy_bundle_compile", "integrity_error");
});

test("S05-04 policy_bundle_self_validate accepts SELF_ONLY and rejects provenance-only context", (context) => {
  context.mock.method(performance, "now", () => 0);
  const expected = expectedBundle(compileFixture());
  // The input omits module_ids; the canonical form and content digest normalize it.
  const input = structuredClone(expected);
  for (const rule of input.rules) delete rule.module_ids;
  const request = { operation: "policy_bundle_self_validate", value: input };
  assert.equal(validateRequest(request), true, JSON.stringify(validateRequest.errors));
  const result = execute(request);
  assert.equal(result.accepted, true, JSON.stringify(result));
  assert.equal(result.operation, "policy_bundle_self_validate");
  assert.equal(result.proof_kind, "SELF_ONLY");
  assert.equal(result.provenance_proof, null);
  assert.equal(result.digest, expected.content_digest);
  assert.equal(result.canonical_hex, hex(expected));
  const canonical = JSON.parse(Buffer.from(result.canonical_hex, "hex"));
  assert.deepEqual(Object.keys(canonical).sort(), Object.keys(expected).sort());
  assert.equal(canonical.content_digest, expected.content_digest);
  assert.deepEqual(canonical.content_signatures, ["A.B.C"]);
  assert.equal(canonical.rules.every((rule) => Array.isArray(rule.module_ids)), true);
  assert.equal(validateResult(result), true);
  const extraContext = { operation: "policy_bundle_self_validate", value: { ...structuredClone(expected), available_features: ["approval-grant-v1"] } };
  assert.equal(validateRequest(extraContext), false);
  assertRejected(execute(extraContext), "policy_bundle_self_validate", "invalid_request");
  const extraEffectiveNow = { operation: "policy_bundle_self_validate", value: { ...structuredClone(expected), effective_now: EFFECTIVE_NOW } };
  assertRejected(execute(extraEffectiveNow), "policy_bundle_self_validate", "invalid_request");
});

test("S05-04 policy_bundle_self_validate rejects content, composition, manifest-set and closure drift", (context) => {
  context.mock.method(performance, "now", () => 0);
  const self = (mutate) => {
    const value = expectedBundle(compileFixture());
    mutate(value);
    return execute({ operation: "policy_bundle_self_validate", value });
  };
  const rejectsSelf = (mutate, errorCode) => assertRejected(self(mutate), "policy_bundle_self_validate", errorCode);
  rejectsSelf((value) => { value.content_digest = `sha256:${"0".repeat(64)}`; }, "integrity_error");
  rejectsSelf((value) => { value.composition_digest = `sha256:${"0".repeat(64)}`; }, "integrity_error");
  rejectsSelf((value) => { value.manifest_set_digest = `sha256:${"0".repeat(64)}`; }, "integrity_error");
  rejectsSelf((value) => { value.rbac_input_digest = `sha256:${"0".repeat(64)}`; }, "integrity_error");
  rejectsSelf((value) => { value.required_features = []; }, "integrity_error");
  rejectsSelf((value) => { value.effective_actions[0].effective_category = "LOCAL_READ"; }, "integrity_error");
  // Byte-identical bundle actions are structural invalid_request and are
  // settled before any descriptor digest is recomputed.
  rejectsSelf((value) => { value.effective_actions.push(structuredClone(value.effective_actions[0])); }, "invalid_request");
  rejectsSelf((value) => {
    const drifted = structuredClone(value.effective_actions[0]);
    drifted.action = "urn:omni:action:acme.report:write";
    drifted.action_descriptor_digest = `sha256:${"f".repeat(64)}`;
    const duplicate = structuredClone(value.effective_actions[0]);
    value.effective_actions = [drifted, value.effective_actions[0], duplicate];
  }, "invalid_request");
  // A different canonical body for one action identity stays integrity_error.
  rejectsSelf((value) => {
    const unsound = structuredClone(value.effective_actions[0]);
    unsound.action_descriptor_digest = `sha256:${"f".repeat(64)}`;
    value.effective_actions.push(unsound);
  }, "integrity_error");
  rejectsSelf((value) => { value.effective_actions = []; }, "integrity_error");
  rejectsSelf((value) => { value.not_before = "2026-11-27T00:00:00.000Z"; }, "integrity_error");
  rejectsSelf((value) => { value.rules[0].expires_at = "2026-11-27T00:00:00.000Z"; }, "integrity_error");
  rejectsSelf((value) => { value.rules.push(structuredClone(value.rules[0])); }, "invalid_request");
  rejectsSelf((value) => { value.rules.push({ ...structuredClone(value.rules[0]), effect: "DENY" }); }, "integrity_error");
  rejectsSelf((value) => { value.rules[0].source_scope = { ...callerScope(), tenant_id: "other", scope_key: "caller:other:portal" }; }, "integrity_error");
  rejectsSelf((value) => { value.policy_dependencies.reverse(); }, "integrity_error");
  rejectsSelf((value) => { value.policy_dependencies.pop(); }, "integrity_error");
  rejectsSelf((value) => { value.scope = { ...callerScope(), scope_key: "caller:acme:other" }; }, "invalid_request");
  rejectsSelf((value) => { value.rules[0].source_scope = { ...value.rules[0].source_scope, scope_key: "tenant:acme" }; }, "invalid_request");
  // Unknown feature names are invalid_request before any digest relation work.
  rejectsSelf((value) => { value.required_features = ["not-a-catalog-feature-v1"]; value.composition_digest = `sha256:${"0".repeat(64)}`; }, "invalid_request");
  rejectsSelf((value) => { value.rules[0].required_features = ["not-a-catalog-feature-v1"]; value.composition_digest = `sha256:${"0".repeat(64)}`; }, "invalid_request");
});

test("S05-04 policy_bundle_self_validate settles mixed action identities in first-seen order", (context) => {
  context.mock.method(performance, "now", () => 0);
  const self = (order) => {
    const value = expectedBundle(compileFixture());
    const a = structuredClone(value.effective_actions[0]);
    const b = resealedAction({ ...structuredClone(a), effective_max_stale_ms: a.effective_max_stale_ms + 1 });
    const byKey = { A: a, B: b };
    value.effective_actions = order.map((key) => structuredClone(byKey[key]));
    value.content_digest = resealBundle(value).content_digest;
    return execute({ operation: "policy_bundle_self_validate", value });
  };
  assertRejected(self(["A", "B", "A"]), "policy_bundle_self_validate", "integrity_error");
  assertRejected(self(["A", "A", "B"]), "policy_bundle_self_validate", "invalid_request");
  assertRejected(self(["B", "A", "A"]), "policy_bundle_self_validate", "integrity_error");
});

test("S05-04 policy_bundle_provenance_validate returns the full PROVENANCE proof with an independent proof digest", (context) => {
  context.mock.method(performance, "now", () => 0);
  const fixture = compileFixture();
  const bundle = expectedBundle(fixture);
  const request = provenanceFixture(fixture, bundle);
  assert.equal(validateRequest(request), true, JSON.stringify(validateRequest.errors));
  const result = execute(request);
  assert.equal(result.accepted, true, JSON.stringify(result));
  assert.equal(result.operation, "policy_bundle_provenance_validate");
  assert.equal(result.proof_kind, "PROVENANCE");
  const proof = {
    schema: PROOF_DOMAIN,
    contract_version: "1.0",
    scope: bundle.scope,
    policy_revision: bundle.policy_revision,
    composition_digest: bundle.composition_digest,
    rbac_inputs_digest: bundle.rbac_input_digest,
    manifest_set_digest: bundle.manifest_set_digest,
    source_digests: fixture.value.policy_dependencies.map((item) => item.digest),
    available_features: [...FIXTURE_FEATURES],
    effective_now: EFFECTIVE_NOW,
  };
  const proofDigest = domainDigest(PROOF_DOMAIN, proof);
  assert.equal(result.digest, proofDigest);
  assert.equal(result.canonical_hex, hex(proof));
  assert.deepEqual(result.provenance_proof, { ...proof, proof_digest: proofDigest });
  assert.deepEqual(Object.keys(result.provenance_proof).sort(), [
    "available_features", "composition_digest", "contract_version", "effective_now", "manifest_set_digest",
    "policy_revision", "proof_digest", "rbac_inputs_digest", "schema", "scope", "source_digests",
  ]);
  assert.equal(result.provenance_proof.proof_digest, domainDigest(PROOF_DOMAIN, Object.fromEntries(Object.entries(result.provenance_proof).filter(([key]) => key !== "proof_digest"))));
  assert.equal(result.decision, null);
  assert.deepEqual(result.suppressed_effects, []);
  assert.equal(validateResult(result), true);
  // source_digests keep dependency order, deduplicated.
  assert.deepEqual(result.provenance_proof.source_digests, [bundle.policy_dependencies[0].digest, bundle.policy_dependencies[1].digest, bundle.policy_dependencies[2].digest]);
  const reversedAvailable = provenanceFixture(fixture, bundle, { available_features: ["resource-attributes-v1", "policy-rbac-v1", "approval-grant-v1", "policy-ast-v1"] });
  const reversed = execute(reversedAvailable);
  assert.equal(reversed.accepted, true);
  // A feature superset in any order is accepted and normalized canonically.
  assert.deepEqual(reversed.provenance_proof.available_features, [...FIXTURE_FEATURES, "resource-attributes-v1"]);
});

test("S05-04 policy_bundle_provenance_validate rejects unavailable features, stale time and integrity drift in priority order", (context) => {
  context.mock.method(performance, "now", () => 0);
  const fixture = compileFixture();
  const bundle = expectedBundle(fixture);
  const run = (overrides) => execute(provenanceFixture(fixture, bundle, overrides));
  assertRejected(execute(provenanceFixture(fixture, bundle, { available_features: [] })), "policy_bundle_provenance_validate", "invalid_request");
  assertRejected(execute(provenanceFixture(fixture, bundle, { available_features: ["not-a-catalog-feature-v1"] })), "policy_bundle_provenance_validate", "invalid_request");
  assertRejected(run({ effective_now: "2026-11-26T00:00:00.000Z" }), "policy_bundle_provenance_validate", "snapshot_stale");
  assertRejected(run({ effective_now: "2026-11-24T00:00:00.000Z" }), "policy_bundle_provenance_validate", "snapshot_stale");
  const missingNow = provenanceFixture(fixture, bundle);
  delete missingNow.value.effective_now;
  assertRejected(execute(missingNow), "policy_bundle_provenance_validate", "invalid_request");
  // integrity over stale: a tampered dependency digest wins against a stale effective_now.
  const staleDependency = provenanceFixture(fixture, bundle, { effective_now: "2026-12-01T00:00:00.000Z" });
  staleDependency.value.bundle = structuredClone(bundle);
  staleDependency.value.bundle.composition_digest = `sha256:${"0".repeat(64)}`;
  assertRejected(execute(staleDependency), "policy_bundle_provenance_validate", "integrity_error");
  // scope over stale: a cross-scope RBAC input is an integrity error.
  const crossScope = provenanceFixture(fixture, bundle, { effective_now: "2026-12-01T00:00:00.000Z" });
  crossScope.value.rbac_inputs[1].role_definitions[0].scope = globalScope();
  crossScope.value.bundle.policy_dependencies[1].rbac_input_digest = domainDigest(RBAC_INPUT_DOMAIN, { role_bindings: crossScope.value.rbac_inputs[1].role_bindings, role_definitions: crossScope.value.rbac_inputs[1].role_definitions });
  assertRejected(execute(crossScope), "policy_bundle_provenance_validate", "integrity_error");
  // invalid over all: an unavailable feature outranks content drift and staleness.
  const invalidOverAll = provenanceFixture(fixture, structuredClone(bundle), { available_features: [], effective_now: "2026-12-01T00:00:00.000Z" });
  assertRejected(execute(invalidOverAll), "policy_bundle_provenance_validate", "invalid_request");
  const unknownFeatureOverAll = provenanceFixture(fixture, bundle, { available_features: ["not-a-catalog-feature-v1"], effective_now: "2026-12-01T00:00:00.000Z" });
  unknownFeatureOverAll.value.bundle = structuredClone(bundle);
  unknownFeatureOverAll.value.bundle.content_digest = `sha256:${"0".repeat(64)}`;
  assertRejected(execute(unknownFeatureOverAll), "policy_bundle_provenance_validate", "invalid_request");
  const tamperedContent = provenanceFixture(fixture, structuredClone(bundle));
  tamperedContent.value.bundle.content_digest = `sha256:${"0".repeat(64)}`;
  assertRejected(execute(tamperedContent), "policy_bundle_provenance_validate", "integrity_error");
  const emptyWindows = provenanceFixture(fixture, bundle, { input_windows: [] });
  assertRejected(execute(emptyWindows), "policy_bundle_provenance_validate", "invalid_request");
  const windowDrift = provenanceFixture(fixture, bundle, { input_windows: [{ not_before: "2026-11-25T00:00:00.000Z", valid_until: "2026-11-27T00:00:00.000Z", max_stale_ms: 1000 }] });
  assertRejected(execute(windowDrift), "policy_bundle_provenance_validate", "integrity_error");
});

test("S05-04 policy_bundle_provenance_validate re-derives DIRECT and ROLE_BINDING rule sources", (context) => {
  context.mock.method(performance, "now", () => 0);
  const fixture = compileFixture();
  const bundle = expectedBundle(fixture);
  // A rule mutation is applied to the fragment and propagated (dependency and
  // composition digests, rule union, content digest) so the source relation is
  // the only remaining defect.
  const reseal = (value) => {
    const body = structuredClone(value);
    delete body.content_digest;
    delete body.content_signatures;
    value.content_digest = domainDigest(BUNDLE_DOMAIN, body);
  };
  const withRule = (origin, mutate) => {
    const request = provenanceFixture(fixture, structuredClone(bundle));
    const fragmentIndex = request.value.fragments.findIndex((item) => item.rules.some((rule) => rule.rule_origin === origin));
    const rule = request.value.fragments[fragmentIndex].rules.find((item) => item.rule_origin === origin);
    mutate(rule);
    request.value.bundle.policy_dependencies[fragmentIndex].digest = fragmentDigestOf(request.value.fragments[fragmentIndex]);
    request.value.bundle.composition_digest = domainDigest(COMPOSITION_DOMAIN, {
      policy_dependencies: request.value.bundle.policy_dependencies,
      rbac_compiler_owner: request.value.bundle.rbac_compiler_owner,
      rbac_compiler_revision: request.value.bundle.rbac_compiler_revision,
      rbac_compiler_version: request.value.bundle.rbac_compiler_version,
      scope: request.value.bundle.scope,
    });
    request.value.bundle.rules = canonicalSort(request.value.fragments.flatMap((item) => item.rules.map((rule) => ({ ...rule, module_ids: canonicalSort(rule.module_ids ?? []) }))));
    reseal(request.value.bundle);
    return execute(request);
  };
  assertRejected(withRule("DIRECT", (rule) => { rule.source_digest = `sha256:${"0".repeat(64)}`; }), "policy_bundle_provenance_validate", "integrity_error");
  assertRejected(withRule("DIRECT", (rule) => { rule.source_revision = "2"; }), "policy_bundle_provenance_validate", "invalid_request");
  assertRejected(withRule("DIRECT", (rule) => { rule.source_permission_id = "read"; }), "policy_bundle_provenance_validate", "invalid_request");
  assertRejected(withRule("ROLE_BINDING", (rule) => { rule.rule_id = `rb-${"0".repeat(64)}`; }), "policy_bundle_provenance_validate", "integrity_error");
  assertRejected(withRule("ROLE_BINDING", (rule) => { rule.source_digest = `sha256:${"0".repeat(64)}`; }), "policy_bundle_provenance_validate", "integrity_error");
  assertRejected(withRule("ROLE_BINDING", (rule) => { rule.source_role_binding_id = "missing-binding"; }), "policy_bundle_provenance_validate", "integrity_error");
  assertRejected(withRule("ROLE_BINDING", (rule) => { rule.source_permission_id = "missing-permission"; }), "policy_bundle_provenance_validate", "integrity_error");
  assertRejected(withRule("ROLE_BINDING", (rule) => { rule.source_role_definition_revision = "2"; }), "policy_bundle_provenance_validate", "integrity_error");
  // The bundle rules and descriptors must equal the fragment union exactly.
  const ruleDrift = provenanceFixture(fixture, structuredClone(bundle));
  ruleDrift.value.bundle.rules = ruleDrift.value.bundle.rules.filter((rule) => rule.rule_origin === "DIRECT");
  assertRejected(execute(ruleDrift), "policy_bundle_provenance_validate", "integrity_error");
  const descriptorDrift = provenanceFixture(fixture, structuredClone(bundle));
  descriptorDrift.value.fragments[2].effective_actions = [];
  assertRejected(execute(descriptorDrift), "policy_bundle_provenance_validate", "integrity_error");
  const manifestDrift = provenanceFixture(fixture, bundle, { manifest_actions: { [ACTION_READ]: `sha256:${"3".repeat(64)}` } });
  assertRejected(execute(manifestDrift), "policy_bundle_provenance_validate", "integrity_error");
  const missingName = provenanceFixture(fixture, bundle, { resource_attribute_type_map: { owner_id: "STRING" } });
  assertRejected(execute(missingName), "policy_bundle_provenance_validate", "integrity_error");
});

test("S05-04 removed alias stays unrouted while S05-05 operations keep their identity", () => {
  const fixture = compileFixture();
  const alias = bytes({ ...fixture, operation: "policy_bundle_validate" });
  const aliasResult = executePolicyOperation(alias);
  assertRejected(aliasResult, "unknown", "invalid_request");
  // The four S05-05 operations are routed and keep their identity when the
  // body does not match their own request schema; names outside the inventory
  // fall back to the unknown sentinel.
  for (const operation of [
    "policy_decision",
    "policy_head_validate",
    "delegation_constraints_validate",
    "authorization_data_scope_validate",
  ]) {
    assert.equal(stageOperations.includes(operation), true, operation);
    assertRejected(executePolicyOperation(bytes({ ...fixture, operation })), operation, "invalid_request");
  }
  assertRejected(executePolicyOperation(bytes({ ...fixture, operation: "not_an_operation" })), "unknown", "invalid_request");
  assert.equal(stageOperations.includes("policy_bundle_validate"), false);
  assert.equal(generatedCatalog.policy_operation_registry.removed_operations.some((item) => item.operation === "policy_bundle_validate" && item.disposition === "removed-without-alias"), true);
  assert.equal(Object.hasOwn(packageRoot, "policyBundleValidate"), false);
});

function jsonNodeCount(value) {
  if (Array.isArray(value)) return 1 + value.reduce((total, item) => total + jsonNodeCount(item), 0);
  if (value !== null && typeof value === "object") return 1 + Object.values(value).reduce((total, item) => total + jsonNodeCount(item), 0);
  return 1;
}

function conditionNodeCount(expression) {
  if (expression === null || typeof expression !== "object") return 0;
  return (Object.hasOwn(expression, "op") ? 1 : 0) + (expression.args ?? []).reduce((total, item) => total + conditionNodeCount(item), 0);
}

// S05_OPERATION_BUDGET_V1 as measured for the bundle operations: json nodes,
// rule-condition op nodes, rules, effective actions and relation edges. RBAC
// permissions and bindings are flattened over every input (P + B*P); compile
// reads policy_dependencies from the request, provenance from its bundle.
function bundleWorkUnits(request, dependencies) {
  const { value } = request;
  const rules = value.fragments.flatMap((item) => item.rules);
  const permissions = value.rbac_inputs.reduce(
    (total, input) => input.role_definitions.reduce((count, role) => count + role.permissions.length, total),
    0,
  );
  const bindings = value.rbac_inputs.reduce((total, input) => total + input.role_bindings.length, 0);
  const edges = dependencies.length
    + rules.reduce((total, rule) => total + rule.actions.length, 0)
    + Object.keys(value.manifest_actions).length
    + permissions
    + bindings * permissions;
  return jsonNodeCount(request)
    + rules.reduce((total, rule) => total + conditionNodeCount(rule.conditions), 0)
    + 2 * rules.length
    + 2 * value.fragments.reduce((total, item) => total + item.effective_actions.length, 0)
    + edges;
}

const compileWorkUnits = (request) => bundleWorkUnits(request, request.value.policy_dependencies);

test("S05-04 aggregate budget accepts the exact work_units limit and rejects one unit above", (context) => {
  context.mock.method(performance, "now", () => 0);
  const limit = generatedCatalog.policy_budget_profiles.S05_OPERATION_BUDGET_V1.limits.work_units;
  // Extra ACTIVE bindings and permissions in the CALLER input only add relation
  // edges (bindings × permissions); the dependency digest is recomputed.
  const candidate = (bindingCount, permissionCount) => {
    const fixture = compileFixture();
    const input = fixture.value.rbac_inputs[2];
    const basePermission = permission();
    input.role_definitions[0].permissions = Array.from({ length: permissionCount - 1 }, (_, index) => permission({ permission_id: `read-${index}` }));
    input.role_definitions[0].permissions.push(basePermission);
    input.role_bindings = Array.from({ length: bindingCount - 1 }, (_, index) => roleBinding({ role_binding_id: `bind-read-${index}` }));
    input.role_bindings.push(roleBinding());
    fixture.value.policy_dependencies[2].rbac_input_digest = domainDigest(RBAC_INPUT_DOMAIN, { role_bindings: canonicalSort(input.role_bindings), role_definitions: canonicalSort(input.role_definitions) });
    return fixture;
  };
  // work_units is linear in the permission count for a fixed binding count, so
  // each binding count yields one candidate; keep the one whose remainder fits
  // into module_ids (at most 64 per rule).
  let fixture = candidate(1, 1);
  let remainder = limit - compileWorkUnits(fixture);
  for (let bindingCount = 1; bindingCount <= 200; bindingCount += 1) {
    const nodesPerPermission = jsonNodeCount(permission()) + 1 + bindingCount + 2;
    const base = compileWorkUnits(candidate(bindingCount, 1));
    const permissionCount = Math.min(1024, Math.max(1, Math.floor((limit - base) / nodesPerPermission)));
    const next = candidate(bindingCount, permissionCount);
    const nextRemainder = limit - compileWorkUnits(next);
    // The exact-limit request must stay inside every other budget dimension.
    const jsonNodes = generatedCatalog.policy_budget_profiles.S05_OPERATION_BUDGET_V1.limits.json_nodes;
    // Two direct rules still omit module_ids; sealing them as [] costs two nodes.
    if (nextRemainder >= 2 && nextRemainder <= 3 * 64 && nextRemainder < remainder && jsonNodeCount(next) + nextRemainder <= jsonNodes) {
      fixture = next;
      remainder = nextRemainder;
    }
    if (base > limit) break;
  }
  for (const rule of fixture.value.fragments.flatMap((item) => item.rules)) rule.module_ids ??= [];
  remainder = limit - compileWorkUnits(fixture);
  assert.ok(remainder >= 0, String(remainder));
  let remaining = remainder;
  for (const rule of fixture.value.fragments.flatMap((item) => item.rules)) {
    const count = Math.min(64, remaining);
    rule.module_ids = Array.from({ length: count }, (_, index) => `module-${index}`);
    remaining -= count;
  }
  assert.equal(remaining, 0);
  // module_ids are part of each fragment, so the dependency digests follow.
  fixture.value.fragments.forEach((item, index) => {
    fixture.value.policy_dependencies[index].digest = fragmentDigestOf(item);
  });
  assert.equal(compileWorkUnits(fixture), limit);
  assert.equal(validateRequest(fixture), true, JSON.stringify(validateRequest.errors));
  const accepted = execute(fixture);
  assert.equal(accepted.accepted, true, JSON.stringify(accepted));
  assert.equal(validateResult(accepted), true);
  const over = structuredClone(fixture);
  over.value.fragments[0].rules[0].module_ids.push("module-overflow");
  assert.equal(compileWorkUnits(over), limit + 1);
  assertRejected(execute(over), "policy_bundle_compile", "invalid_request");
});

test("legacy oracle fault global has no effect on the production dispatcher", (context) => {
  context.mock.method(performance, "now", () => 0);
  const request = fragmentRequest(fragment(callerScope(), [fragmentRule()]));
  globalThis.__FOUNDATION_POLICY_ORACLE_FAULT__ = "injected";
  try {
    assert.equal(execute(request).accepted, true);
    // Schema failures still reject with invalid_request.
    assertRejected(execute(fragmentRequest({})), "policy_fragment_digest", "invalid_request");
  } finally {
    delete globalThis.__FOUNDATION_POLICY_ORACLE_FAULT__;
  }
  assert.equal(Object.hasOwn(packageRoot, "executePolicyOperationWithRuntimeFault"), false);
  assert.equal(Object.hasOwn(packageRoot, "createPolicyOperationDispatcher"), false);
});

test("S05-04 runtime fault injection maps to internal after schema and budget", (context) => {
  context.mock.method(performance, "now", () => 0);
  const request = fragmentRequest(fragment(callerScope(), [fragmentRule()]));
  const schemaFailures = [
    fragmentRequest({}),
    fragmentRequest({ scope: callerScope(), policy_revision: "1", rules: [], effective_actions: "not-an-array" }),
  ];
  // The fault is passed per call through the test-only entry.
  assertRejected(executePolicyOperationWithRuntimeFault(bytes(request), "injected"), "policy_fragment_digest", "internal");
  // Schema failures keep invalid_request: the fault is raised after schema and budget.
  for (const invalid of schemaFailures) {
    assertRejected(executePolicyOperationWithRuntimeFault(bytes(invalid), "injected"), "policy_fragment_digest", "invalid_request");
  }
  // Aggregate work_units above the limit keeps invalid_request: extra CALLER
  // bindings multiply the binding-permission relation edges while the other
  // budget dimensions stay inside their limits.
  const overWorkUnits = compileFixture();
  const callerInput = overWorkUnits.value.rbac_inputs[2];
  callerInput.role_definitions[0].permissions = Array.from({ length: 100 }, (_, index) => permission({ permission_id: `bulk-${index}` }));
  callerInput.role_bindings = Array.from({ length: 200 }, (_, index) => roleBinding({ role_binding_id: `bind-bulk-${index}` }));
  const limits = generatedCatalog.policy_budget_profiles.S05_OPERATION_BUDGET_V1.limits;
  assert.equal(validateRequest(overWorkUnits), true);
  assert.ok(jsonNodeCount(overWorkUnits) <= limits.json_nodes);
  assert.ok(bytes(overWorkUnits).length <= limits.request_bytes);
  assert.ok(compileWorkUnits(overWorkUnits) > limits.work_units);
  assertRejected(execute(overWorkUnits), "policy_bundle_compile", "invalid_request");
  assertRejected(executePolicyOperationWithRuntimeFault(bytes(overWorkUnits), "injected"), "policy_bundle_compile", "invalid_request");
  // The aggregate deadline also runs before the fault: the first clock reading
  // is the start and every later reading exceeds 50 ms.
  context.mock.restoreAll();
  let clock = 0;
  context.mock.method(performance, "now", () => (clock++ === 0 ? 0 : 51));
  assertRejected(execute(request), "policy_fragment_digest", "invalid_request");
  clock = 0;
  assertRejected(executePolicyOperationWithRuntimeFault(bytes(request), "injected"), "policy_fragment_digest", "invalid_request");
  // An empty or absent fault dispatches through the public entry unchanged.
  context.mock.restoreAll();
  context.mock.method(performance, "now", () => 0);
  for (const fault of ["", null, undefined]) {
    assert.equal(executePolicyOperationWithRuntimeFault(bytes(request), fault).accepted, true);
    assert.deepEqual(executePolicyOperationWithRuntimeFault(bytes(request), fault), executePolicyOperation(bytes(request)));
  }
  assert.equal(execute(request).accepted, true);
});

const provenanceWorkUnits = (request) => bundleWorkUnits(request, request.value.bundle.policy_dependencies);

// Propagate fragment changes (dependency digests), composition and content
// digests into a provenance bundle so only the intended defect remains.
function syncProvenanceBundle(request) {
  request.value.fragments.forEach((item, index) => {
    request.value.bundle.policy_dependencies[index].digest = fragmentDigestOf(item);
  });
  // Rules are copied in their normalized form (module_ids sorted) because the
  // content digest is taken over the normalized bundle.
  request.value.bundle.rules = canonicalSort(request.value.fragments.flatMap((item) => item.rules.map((rule) => ({ ...rule, module_ids: canonicalSort(rule.module_ids ?? []) }))));
  request.value.bundle.composition_digest = domainDigest(COMPOSITION_DOMAIN, {
    policy_dependencies: request.value.bundle.policy_dependencies,
    rbac_compiler_owner: request.value.bundle.rbac_compiler_owner,
    rbac_compiler_revision: request.value.bundle.rbac_compiler_revision,
    rbac_compiler_version: request.value.bundle.rbac_compiler_version,
    scope: request.value.bundle.scope,
  });
  const body = structuredClone(request.value.bundle);
  delete body.content_digest;
  delete body.content_signatures;
  request.value.bundle.content_digest = domainDigest(BUNDLE_DOMAIN, body);
}

test("S05-04 provenance budget counts bundle.policy_dependencies and flattened RBAC relations", (context) => {
  context.mock.method(performance, "now", () => 0);
  const limits = generatedCatalog.policy_budget_profiles.S05_OPERATION_BUDGET_V1.limits;
  // Extra bindings and permissions live in the CALLER input; permissions and
  // bindings are flattened over all three inputs before P + B*P is counted.
  // The extra permissions sit in a separate role so the compiled ROLE_BINDING
  // rule keeps its source preimage.
  const candidate = (bindingCount, permissionCount) => {
    const fixture = compileFixture();
    const input = fixture.value.rbac_inputs[2];
    input.role_definitions.push(roleDefinition({
      role_id: "bulk",
      permissions: Array.from({ length: permissionCount }, (_, index) => permission({ permission_id: `bulk-${index}` })),
    }));
    input.role_bindings = Array.from({ length: bindingCount - 1 }, (_, index) => roleBinding({ role_binding_id: `bind-read-${index}` }));
    input.role_bindings.push(roleBinding());
    fixture.value.policy_dependencies[2].rbac_input_digest = domainDigest(RBAC_INPUT_DOMAIN, { role_bindings: canonicalSort(input.role_bindings), role_definitions: canonicalSort(input.role_definitions) });
    const request = provenanceFixture(fixture, expectedBundle(fixture));
    for (const rule of request.value.fragments.flatMap((item) => item.rules)) rule.module_ids ??= [];
    syncProvenanceBundle(request);
    return request;
  };
  let tuned = candidate(1, 1);
  let remainder = limits.work_units - provenanceWorkUnits(tuned);
  for (let bindingCount = 1; bindingCount <= 200; bindingCount += 1) {
    const base = provenanceWorkUnits(candidate(bindingCount, 1));
    if (base > limits.work_units) break;
    const nodesPerPermission = jsonNodeCount(permission()) + 1 + bindingCount + 2;
    const permissionCount = Math.min(1024, Math.max(1, Math.floor((limits.work_units - base) / nodesPerPermission)));
    const next = candidate(bindingCount, permissionCount);
    const nextRemainder = limits.work_units - provenanceWorkUnits(next);
    // Every padding module_id is two more json nodes (the fragment rule and
    // its copy in bundle.rules), so the exact-limit request must stay inside
    // the json_nodes dimension as well and the remainder must be even.
    if (nextRemainder >= 0 && nextRemainder <= 6 * 64 && nextRemainder % 2 === 0 && nextRemainder < remainder && jsonNodeCount(next) + nextRemainder <= limits.json_nodes) {
      tuned = next;
      remainder = nextRemainder;
    }
  }
  assert.ok(remainder >= 0 && remainder <= 6 * 64, String(remainder));
  // module_ids are sorted canonically by the SDK, so padding uses fixed-width
  // ids whose insertion order is already canonical; a DIRECT source digest
  // covers module_ids, so padded DIRECT rules are resealed.
  const pad = (rule, ids) => {
    rule.module_ids = ids;
    if (rule.rule_origin === "DIRECT") Object.assign(rule, sealDirectRule(rule));
  };
  let remaining = remainder / 2;
  for (const rule of tuned.value.fragments.flatMap((item) => item.rules)) {
    const count = Math.min(64, remaining);
    pad(rule, Array.from({ length: count }, (_, index) => `module-${String(index).padStart(3, "0")}`));
    remaining -= count;
  }
  assert.equal(remaining, 0);
  syncProvenanceBundle(tuned);
  assert.equal(provenanceWorkUnits(tuned), limits.work_units);
  // The three bundle dependencies are part of the provenance relation edges.
  assert.equal(bundleWorkUnits(tuned, []), limits.work_units - 3);
  assert.equal(validateRequest(tuned), true, JSON.stringify(validateRequest.errors));
  const accepted = execute(tuned);
  assert.equal(accepted.accepted, true, JSON.stringify(accepted));
  assert.equal(validateResult(accepted), true);
  // Two units above the limit (one module_id in both rule copies) is rejected;
  // without the three dependencies it would still be below the limit, which
  // pins the dependency count.
  const over = structuredClone(tuned);
  const padded = over.value.fragments[0].rules[0];
  pad(padded, [...padded.module_ids, "module-overflow"]);
  syncProvenanceBundle(over);
  assert.equal(provenanceWorkUnits(over), limits.work_units + 2);
  assert.equal(bundleWorkUnits(over, []), limits.work_units - 1);
  assertRejected(execute(over), "policy_bundle_provenance_validate", "invalid_request");
});

// ---- S05-05: authorization data scope, delegation constraints, policy head and decision ----

const S05_05_OPERATIONS = [
  "authorization_data_scope_validate",
  "delegation_constraints_validate",
  "policy_decision",
  "policy_head_validate",
];

function vectorOf(vectorId) {
  const vector = policyVectors.vectors.find((entry) => entry.vector_id === vectorId);
  assert.ok(vector, vectorId);
  return vector;
}

function vectorPayload(vectorId) {
  const vector = vectorOf(vectorId);
  const payload = vector.input.value_ref
    ? structuredClone(policyVectors.values[vector.input.value_ref])
    : structuredClone(vector.input.value);
  for (const mutation of vector.input.mutations ?? []) {
    let target = payload;
    for (let index = 0; index < mutation.path.length - 1; index += 1) target = target[mutation.path[index]];
    target[mutation.path.at(-1)] = structuredClone(mutation.value);
  }
  return payload;
}

// The wire vectors carry pre-dispatcher payloads; the public request is the
// flattened PolicyOperationRequest of the same operation.
function publicRequest(vectorId) {
  const { operation } = vectorOf(vectorId);
  const payload = vectorPayload(vectorId);
  if (operation === "policy_decision") {
    const { resource_attribute_types, ...rest } = payload;
    return {
      operation,
      ...rest,
      resource_attribute_type_map: resource_attribute_types ?? {},
      max_duration_ms: 10,
      max_instructions: 4096,
    };
  }
  if (operation === "delegation_constraints_validate") {
    return {
      operation,
      effective_now: "2026-11-25T12:00:00.000Z",
      resource_attribute_type_map: {},
      ...payload,
    };
  }
  if (operation === "authorization_data_scope_validate") {
    return {
      operation,
      effective_now: "2026-11-25T12:00:00.000Z",
      resource_attribute_type_map: { owner_id: "STRING" },
      ...payload,
    };
  }
  return { operation, ...payload };
}

function decisionSubject(result) {
  return JSON.parse(Buffer.from(result.canonical_hex, "hex").toString("utf8"));
}

function resealedAction(action) {
  const body = structuredClone(action);
  delete body.action_descriptor_digest;
  return { ...action, action_descriptor_digest: domainDigest("omni.foundation.effective-action-descriptor.v1", body) };
}

function resealedHead(head) {
  const body = structuredClone(head);
  delete body.head_digest;
  delete body.head_signatures;
  return { ...head, head_digest: domainDigest("omni.foundation.policy-head.v1", body) };
}

function normalizeExpressionForSeal(expression) {
  if (expression === null || typeof expression !== "object") return expression;
  if (!Array.isArray(expression.args)) return structuredClone(expression);
  return {
    op: expression.op,
    args: expression.args.map((argument) => {
      if (typeof argument.op === "string") return normalizeExpressionForSeal(argument);
      if (argument.kind === "LITERAL" && argument.type === "STRING_SET") {
        return { ...structuredClone(argument), value: canonicalSort(argument.value) };
      }
      return structuredClone(argument);
    }),
  };
}

// Re-seals a PolicyBundle after a rule member changed: the content digest is
// taken over the same normalized body the dispatcher rebuilds.
function resealBundle(bundle) {
  const rules = bundle.rules.map((rule) => ({
    ...structuredClone(rule),
    actions: canonicalSort(rule.actions),
    resource_types: canonicalSort(rule.resource_types),
    conditions: rule.conditions === null ? null : normalizeExpressionForSeal(rule.conditions),
    data_scope: rule.data_scope === null
      ? null
      : {
        ...structuredClone(rule.data_scope),
        expression: normalizeExpressionForSeal(rule.data_scope.expression),
        required_features: canonicalSort(rule.data_scope.required_features),
      },
    field_projection: rule.field_projection === null
      ? null
      : { fields: canonicalSort(rule.field_projection.fields) },
    module_ids: rule.module_ids === undefined ? [] : canonicalSort(rule.module_ids),
    required_features: canonicalSort(rule.required_features),
  }));
  const effectiveActions = bundle.effective_actions.map((descriptor) => descriptor.approval_request_field_projection === null
    ? structuredClone(descriptor)
    : {
      ...structuredClone(descriptor),
      approval_request_field_projection: { fields: canonicalSort(descriptor.approval_request_field_projection.fields) },
    });
  const requiredFeatures = canonicalSort([...new Set(rules.flatMap((rule) => rule.required_features))]);
  const normalized = {
    ...structuredClone(bundle),
    rules: canonicalSort(rules),
    effective_actions: canonicalSort(effectiveActions),
    required_features: requiredFeatures,
  };
  delete normalized.content_digest;
  delete normalized.content_signatures;
  return {
    ...bundle,
    required_features: requiredFeatures,
    content_digest: domainDigest("omni.foundation.policy-bundle.v1", normalized),
  };
}

function scopedExpression(expression, overrides = {}) {
  return sealedDataScope({
    attribute_schema_digest: `sha256:${"1".repeat(64)}`,
    expression,
    policy_revision: "1",
    required_features: [],
    resource_type: "urn:omni:resource:acme.report:report",
    scope_id: "scope",
    ...overrides,
  });
}

function authorizationBaseline(overrides = {}) {
  const scope = structuredClone(policyVectors.values.auth_input.value);
  return {
    ...scope,
    data_scope: null,
    data_scope_digest: null,
    field_projection: null,
    field_projection_digest: null,
    ...overrides,
  };
}

test("S05-05 wire vectors reproduce the vector outcome, canonical bytes and digest", () => {
  let checked = 0;
  for (const vector of policyVectors.vectors) {
    if (!S05_05_OPERATIONS.includes(vector.operation)) continue;
    checked += 1;
    const request = publicRequest(vector.vector_id);
    assert.equal(validateRequest(request), true, JSON.stringify(validateRequest.errors));
    const result = execute(request);
    assert.equal(result.operation, vector.operation, vector.vector_id);
    assert.equal(result.accepted, vector.expected.accepted, vector.vector_id);
    if (vector.expected.accepted) {
      assert.equal(result.error_code, null, vector.vector_id);
      assert.equal(result.canonical_hex, vector.expected.canonical_hex, vector.vector_id);
      assert.equal(result.digest, vector.expected.digest ?? null, vector.vector_id);
      assert.deepEqual(result.suppressed_effects, [], vector.vector_id);
    } else {
      assert.equal(result.error_code, vector.expected.error_code, vector.vector_id);
      assert.deepEqual(result.suppressed_effects, effects, vector.vector_id);
    }
    assert.equal(validateResult(result), true, JSON.stringify(validateResult.errors));
  }
  assert.equal(checked, 22);
});

test("policy_decision keeps the wire rank order of integrity, stale, forbidden and runtime", () => {
  const allow = publicRequest("policy.decision.accept.allow");
  const baseline = authorizationBaseline();
  const accepted = execute({ ...allow, authorization_baseline: baseline });
  assert.equal(accepted.accepted, true, JSON.stringify(accepted));
  assert.equal(accepted.decision, "ALLOW");
  assert.equal(accepted.value, "ALLOW");
  assert.deepEqual(accepted.matched_rule_ids, decisionSubject(accepted).matched_rule_ids);
  assert.equal(validateResult(accepted), true, JSON.stringify(validateResult.errors));

  // rank 10 is a half-open window: not_before is inclusive, valid_until is exclusive.
  assert.equal(execute({ ...allow, effective_now: allow.value.not_before }).accepted, true);
  assertRejected(execute({ ...allow, effective_now: allow.value.valid_until }), "policy_decision", "snapshot_stale");

  // rank 7 outranks rank 10.
  const tampered = structuredClone(allow);
  tampered.value.content_digest = `sha256:${"0".repeat(64)}`;
  assertRejected(
    execute({ ...tampered, effective_now: allow.value.valid_until }),
    "policy_decision",
    "integrity_error",
  );

  // rank 10 outranks rank 11.
  const widened = { ...allow, authorization_baseline: { ...baseline, action: "urn:omni:action:acme.report:write" } };
  assertRejected(execute(widened), "policy_decision", "forbidden");
  assertRejected(
    execute({ ...widened, effective_now: allow.value.valid_until }),
    "policy_decision",
    "snapshot_stale",
  );

  // rank 11 outranks rank 12: a widened baseline wins over an evaluation error.
  const runtime = publicRequest("policy.decision.accept.error-deny");
  assert.equal(execute(runtime).accepted, true);
  assert.equal(decisionSubject(execute(runtime)).error, "attribute value is missing: RESOURCE_ATTRIBUTE.owner_id");
  assertRejected(
    execute({ ...runtime, authorization_baseline: { ...baseline, action: "urn:omni:action:acme.report:write" } }),
    "policy_decision",
    "forbidden",
  );
});

test("policy_decision compares the effective authorization with the baseline on five dimensions", () => {
  const allow = publicRequest("policy.decision.accept.allow");
  const baseline = authorizationBaseline();
  assert.equal(execute({ ...allow, authorization_baseline: baseline }).accepted, true);

  const widened = [
    { action: "urn:omni:action:acme.report:write" },
    { resource: { resource_type: "urn:omni:resource:acme.report:other", selector: { kind: "COLLECTION", resource_instance_digest: null } } },
    { field_projection: { fields: ["owner_id"] }, field_projection_digest: domainDigest("omni.foundation.field-projection.v1", { fields: ["owner_id"] }) },
    { not_after: "2026-11-25T00:00:00.000Z" },
  ];
  for (const override of widened) {
    const request = { ...allow, authorization_baseline: { ...baseline, ...override } };
    assert.equal(validateRequest(request), true, JSON.stringify(validateRequest.errors));
    assertRejected(execute(request), "policy_decision", "forbidden");
  }

  // A baseline DataScope may only be narrowed through an AND root.
  const parent = scopedExpression({
    op: "EQ",
    args: [
      { kind: "ATTR", source: "TENANT", name: "tenant_id" },
      { kind: "LITERAL", type: "STRING", value: "acme" },
    ],
  }, { scope_id: "parent" });
  const narrowed = scopedExpression({
    op: "AND",
    args: canonicalSort([
      {
        op: "EQ",
        args: [
          { kind: "ATTR", source: "TENANT", name: "tenant_id" },
          { kind: "LITERAL", type: "STRING", value: "acme" },
        ],
      },
      {
        op: "EQ",
        args: [
          { kind: "ATTR", source: "CALLER", name: "caller_id" },
          { kind: "LITERAL", type: "STRING", value: "portal" },
        ],
      },
    ]),
  }, { scope_id: "child" });
  const withRuleScope = (dataScope) => {
    const request = structuredClone(allow);
    for (const rule of request.value.rules) {
      if (rule.effect !== "ALLOW") continue;
      rule.data_scope = dataScope;
      rule.required_features = canonicalSort([...new Set([...rule.required_features, ...dataScope.required_features])]);
    }
    request.value = resealBundle(request.value);
    return request;
  };
  // The re-sealed bundle is accepted on its own before any baseline is added.
  assert.equal(execute(withRuleScope(narrowed)).accepted, true, JSON.stringify(execute(withRuleScope(narrowed))));
  const parentBaseline = { ...baseline, data_scope: parent, data_scope_digest: parent.scope_digest };
  // A canonically equal child and an AND-root narrowing both stay inside the baseline.
  assert.equal(execute({ ...withRuleScope(parent), authorization_baseline: parentBaseline }).accepted, true);
  assert.equal(execute({ ...withRuleScope(narrowed), authorization_baseline: parentBaseline }).accepted, true);
  // A rule without a DataScope cannot satisfy a baseline that carries one.
  assertRejected(execute({ ...allow, authorization_baseline: parentBaseline }), "policy_decision", "forbidden");
  // An OR root never attenuates the parent.
  const widenedScope = scopedExpression({
    op: "OR",
    args: canonicalSort([
      {
        op: "EQ",
        args: [
          { kind: "ATTR", source: "TENANT", name: "tenant_id" },
          { kind: "LITERAL", type: "STRING", value: "acme" },
        ],
      },
      {
        op: "EQ",
        args: [
          { kind: "ATTR", source: "CALLER", name: "caller_id" },
          { kind: "LITERAL", type: "STRING", value: "portal" },
        ],
      },
    ]),
  }, { scope_id: "wide" });
  assertRejected(
    execute({ ...withRuleScope(widenedScope), authorization_baseline: parentBaseline }),
    "policy_decision",
    "forbidden",
  );
  // S1 fail-closed: the AND-root branch may not change a non-expression member.
  const drifted = scopedExpression(narrowed.expression, { scope_id: "drift", resource_type: "urn:omni:resource:acme.report:other" });
  assertRejected(
    execute({ ...withRuleScope(drifted), authorization_baseline: parentBaseline }),
    "policy_decision",
    "forbidden",
  );
});

test("policy_decision consumes the injected fault after rank 11 and keeps the package root closed", () => {
  const allow = publicRequest("policy.decision.accept.allow");
  const widening = createPolicyOperationDispatcher(() => undefined, () => ({ kind: "authorization_widening" }));
  assertRejected(widening(bytes(allow)), "policy_decision", "forbidden");

  const other = createPolicyOperationDispatcher(() => undefined, () => "combined authorizer failure");
  const denied = other(bytes(allow));
  assert.equal(denied.accepted, true);
  assert.equal(denied.decision, "DENY");
  assert.equal(denied.value, "DENY");
  assert.deepEqual(denied.matched_rule_ids, []);
  assert.deepEqual(denied.suppressed_effects, []);
  assert.equal(validateResult(denied), true, JSON.stringify(validateResult.errors));
  const subject = decisionSubject(denied);
  assert.equal(subject.error, "injected runtime evaluation fault");
  assert.deepEqual(subject.data_scopes, []);
  assert.equal(subject.field_projection, null);

  // An earlier rejection is never masked by the injected fault.
  assertRejected(
    widening(bytes({ ...allow, effective_now: allow.value.valid_until })),
    "policy_decision",
    "snapshot_stale",
  );

  // The unchanged string entry reaches the same rank-12 shape for a decision.
  const legacy = executePolicyOperationWithRuntimeFault(bytes(allow), "injected");
  assert.equal(legacy.accepted, true);
  assert.equal(legacy.decision, "DENY");
  assert.equal(decisionSubject(legacy).error, "injected runtime evaluation fault");

  // Non-decision operations keep the pre-semantics injection point.
  const fragmentValue = fragmentRequest(fragment(callerScope(), [fragmentRule()]));
  assertRejected(
    executePolicyOperationWithRuntimeFault(bytes(fragmentValue), "injected"),
    "policy_fragment_digest",
    "internal",
  );
  assert.equal(widening(bytes(fragmentValue)).accepted, true);
  assert.equal(Object.hasOwn(packageRoot, "createPolicyOperationDispatcher"), false);
  assert.equal(Object.hasOwn(packageRoot, "executePolicyOperationWithRuntimeFault"), false);
});

test("policy_head_validate accepts an idempotent replay and rejects rollback and gaps", () => {
  const transition = publicRequest("policy.head.accept.transition");
  const accepted = execute(transition);
  assert.equal(accepted.accepted, true, JSON.stringify(accepted));
  assert.equal(accepted.digest, transition.value.head_digest);

  // previous = null imposes no transition constraint.
  const withoutPrevious = execute({
    operation: "policy_head_validate",
    value: transition.value,
    bundle: transition.bundle,
    checkpoint: transition.checkpoint,
  });
  assert.equal(withoutPrevious.accepted, true, JSON.stringify(withoutPrevious));

  // Same head_revision with a complete canonical match is an idempotent replay.
  const replay = execute({ ...transition, previous: structuredClone(transition.value) });
  assert.equal(replay.accepted, true, JSON.stringify(replay));

  // Same head_revision with any different member is a revision conflict.
  const drifted = resealedHead({ ...structuredClone(transition.value), updated_at: "2026-11-25T00:00:01.000Z" });
  assertRejected(execute({ ...transition, previous: drifted }), "policy_head_validate", "revision_conflict");

  // A gap (previous + 2) and a rollback are both revision conflicts.
  const skipped = resealedHead({ ...structuredClone(transition.value), head_revision: "2" });
  assertRejected(execute({ ...transition, previous: skipped }), "policy_head_validate", "revision_conflict");
  assertRejected(
    execute(publicRequest("policy.head.reject-rollback")),
    "policy_head_validate",
    "revision_conflict",
  );

  // A checkpoint mismatch is rank 6 and outranks every transition check.
  const checkpoint = structuredClone(transition);
  checkpoint.checkpoint.composition_digest = `sha256:${"0".repeat(64)}`;
  assertRejected(execute(checkpoint), "policy_head_validate", "integrity_error");
});

test("authorization_data_scope_validate reaches integrity_error and forbidden without context_mismatch", () => {
  const request = publicRequest("policy.authorization.accept.data-scope");
  const accepted = execute(request);
  assert.equal(accepted.accepted, true, JSON.stringify(accepted));
  assert.equal(accepted.digest, domainDigest("omni.foundation.authorization-scope.v1", request.value));

  const mutate = (change) => {
    const mutated = structuredClone(request);
    change(mutated);
    return mutated;
  };
  const integrityCases = [
    (candidate) => { candidate.value.action = "urn:omni:action:acme.report:write"; },
    (candidate) => { candidate.value.resource.resource_type = "urn:omni:resource:acme.report:other"; },
    (candidate) => { candidate.resource_descriptor.resource_type = "urn:omni:resource:acme.report:other"; },
    (candidate) => { candidate.value.resource.selector.resource_instance_digest = `sha256:${"0".repeat(64)}`; },
    (candidate) => { candidate.expected_resource_instance_digest = null; },
    (candidate) => { candidate.value.data_scope_digest = `sha256:${"0".repeat(64)}`; },
    (candidate) => { candidate.value.data_scope = null; },
    (candidate) => { candidate.value.field_projection_digest = `sha256:${"0".repeat(64)}`; },
    (candidate) => { candidate.value.field_projection.fields = ["secret"]; },
    (candidate) => { candidate.resource_attribute_type_map = { owner_id: "STRING", extra: "STRING" }; },
    (candidate) => { candidate.effective_action.action_descriptor_digest = `sha256:${"0".repeat(64)}`; },
  ];
  for (const change of integrityCases) {
    const candidate = mutate(change);
    assert.equal(validateRequest(candidate), true, JSON.stringify(validateRequest.errors));
    assertRejected(execute(candidate), "authorization_data_scope_validate", "integrity_error");
  }

  // rank 10: the deadline is a half-open window.
  assertRejected(
    execute({ ...request, effective_now: request.value.not_after }),
    "authorization_data_scope_validate",
    "snapshot_stale",
  );

  // rank 11: freshness must not be lowered and CRITICAL_APPROVAL must require approval.
  const lowered = mutate((candidate) => { candidate.value.effective_freshness_class = "PUBLIC_NONSECURITY"; });
  assertRejected(execute(lowered), "authorization_data_scope_validate", "forbidden");
  const critical = mutate((candidate) => {
    candidate.effective_action = resealedAction({ ...candidate.effective_action, effective_category: "CRITICAL_APPROVAL" });
    candidate.value.effective_freshness_class = "CRITICAL_APPROVAL";
  });
  assertRejected(execute(critical), "authorization_data_scope_validate", "forbidden");
  const approved = mutate((candidate) => {
    candidate.effective_action = resealedAction({ ...candidate.effective_action, effective_category: "CRITICAL_APPROVAL" });
    candidate.value.effective_freshness_class = "CRITICAL_APPROVAL";
    candidate.value.approval_required = true;
  });
  assert.equal(execute(approved).accepted, true, JSON.stringify(execute(approved)));

  // rank 6 outranks rank 10 and rank 10 outranks rank 11.
  assertRejected(
    execute({ ...mutate((candidate) => { candidate.value.data_scope = null; }), effective_now: request.value.not_after }),
    "authorization_data_scope_validate",
    "integrity_error",
  );
  assertRejected(
    execute({ ...lowered, effective_now: request.value.not_after }),
    "authorization_data_scope_validate",
    "snapshot_stale",
  );
});

test("delegation_constraints_validate enforces the optional window and the attenuation rules", () => {
  const request = publicRequest("policy.delegation.accept.constraints");
  const accepted = execute(request);
  assert.equal(accepted.accepted, true, JSON.stringify(accepted));
  assert.equal(accepted.digest, null);
  assert.equal(accepted.canonical_hex, vectorOf("policy.delegation.accept.constraints").expected.canonical_hex);

  // Both window members are optional and the window is half-open.
  assert.equal(execute({ ...request, not_before: "2026-11-25T00:00:00.000Z" }).accepted, true);
  assertRejected(
    execute({ ...request, not_before: "2026-11-26T00:00:00.000Z" }),
    "delegation_constraints_validate",
    "snapshot_stale",
  );
  assertRejected(
    execute({ ...request, expires_at: "2026-11-25T12:00:00.000Z" }),
    "delegation_constraints_validate",
    "snapshot_stale",
  );
  assertRejected(
    execute({ ...request, not_before: "2026-11-26T00:00:00.000Z", expires_at: "2026-11-25T00:00:00.000Z" }),
    "delegation_constraints_validate",
    "invalid_request",
  );

  const parentExpression = {
    op: "EQ",
    args: [
      { kind: "ATTR", source: "TENANT", name: "tenant_id" },
      { kind: "LITERAL", type: "STRING", value: "acme" },
    ],
  };
  const extraPredicate = {
    op: "EQ",
    args: [
      { kind: "ATTR", source: "CALLER", name: "caller_id" },
      { kind: "LITERAL", type: "STRING", value: "portal" },
    ],
  };
  const parentScope = scopedExpression(parentExpression, { scope_id: "parent" });
  const andScope = scopedExpression({ op: "AND", args: canonicalSort([parentExpression, extraPredicate]) }, { scope_id: "child" });
  const orScope = scopedExpression({ op: "OR", args: canonicalSort([parentExpression, extraPredicate]) }, { scope_id: "wide" });
  const driftedScope = scopedExpression(andScope.expression, { scope_id: "drift", resource_type: "urn:omni:resource:acme.report:other" });
  const equalScope = scopedExpression(parentExpression, { scope_id: "equal" });

  const withChild = (dataScope) => ({
    ...request,
    data_scope: dataScope,
    data_scope_digest: dataScope === null ? null : dataScope.scope_digest,
  });

  assert.equal(execute({ ...withChild(structuredClone(parentScope)), parent_data_scope: parentScope }).accepted, true);
  // A different scope_id with the same expression is not a canonical match.
  assertRejected(
    execute({ ...withChild(equalScope), parent_data_scope: parentScope }),
    "delegation_constraints_validate",
    "forbidden",
  );
  assert.equal(execute({ ...withChild(andScope), parent_data_scope: parentScope }).accepted, true);
  assertRejected(
    execute({ ...withChild(orScope), parent_data_scope: parentScope }),
    "delegation_constraints_validate",
    "forbidden",
  );
  assertRejected(
    execute({ ...withChild(driftedScope), parent_data_scope: parentScope }),
    "delegation_constraints_validate",
    "forbidden",
  );
  assertRejected(
    execute({ ...withChild(null), parent_data_scope: parentScope }),
    "delegation_constraints_validate",
    "forbidden",
  );

  // parent_resource_constraints participates in rank 11 even when it is absent.
  assert.equal(execute({ ...request, resource_constraints: extraPredicate }).accepted, true);
  assert.equal(
    execute({ ...request, resource_constraints: extraPredicate, parent_resource_constraints: parentExpression }).accepted,
    false,
  );
  assertRejected(
    execute({ ...request, resource_constraints: extraPredicate, parent_resource_constraints: parentExpression }),
    "delegation_constraints_validate",
    "forbidden",
  );
  assertRejected(
    execute({ ...request, resource_constraints: null, parent_resource_constraints: parentExpression }),
    "delegation_constraints_validate",
    "forbidden",
  );
  assert.equal(
    execute({
      ...request,
      resource_constraints: { op: "AND", args: canonicalSort([parentExpression, extraPredicate]) },
      parent_resource_constraints: parentExpression,
    }).accepted,
    true,
  );

  // rank 10 outranks rank 11 and rank 6 outranks rank 10.
  assertRejected(
    execute({ ...withChild(orScope), parent_data_scope: parentScope, expires_at: "2026-11-25T12:00:00.000Z" }),
    "delegation_constraints_validate",
    "snapshot_stale",
  );
  assertRejected(
    execute({ ...request, data_scope_digest: `sha256:${"0".repeat(64)}`, expires_at: "2026-11-25T12:00:00.000Z" }),
    "delegation_constraints_validate",
    "integrity_error",
  );
});

test("delegation_constraints_validate rejects a negated parent and a drifting scope identity", () => {
  const request = publicRequest("policy.delegation.accept.constraints");
  const parentExpression = {
    op: "EQ",
    args: [
      { kind: "ATTR", source: "TENANT", name: "tenant_id" },
      { kind: "LITERAL", type: "STRING", value: "acme" },
    ],
  };
  const negatedExpression = {
    op: "AND",
    args: canonicalSort([parentExpression, { op: "NOT", args: [structuredClone(parentExpression)] }]),
  };
  const parentScope = scopedExpression(parentExpression, { scope_id: "parent" });
  const negatedScope = scopedExpression(negatedExpression, { scope_id: "child" });
  const identityScope = scopedExpression(parentExpression, { scope_id: "child" });

  // Negating the parent beside its own conjunction is never an attenuation.
  assertRejected(
    execute({
      ...request,
      resource_constraints: negatedExpression,
      parent_resource_constraints: parentExpression,
    }),
    "delegation_constraints_validate",
    "forbidden",
  );
  assertRejected(
    execute({
      ...request,
      data_scope: negatedScope,
      data_scope_digest: negatedScope.scope_digest,
      parent_data_scope: parentScope,
    }),
    "delegation_constraints_validate",
    "forbidden",
  );
  // An equal expression never exempts the DataScope identity of the child.
  assertRejected(
    execute({
      ...request,
      data_scope: identityScope,
      data_scope_digest: identityScope.scope_digest,
      parent_data_scope: parentScope,
    }),
    "delegation_constraints_validate",
    "forbidden",
  );
});

test("policy_decision rejects a negated baseline scope, a drifting scope identity and byte-identical effective actions", () => {
  const allow = publicRequest("policy.decision.accept.allow");
  const baseline = authorizationBaseline();
  const parentExpression = {
    op: "EQ",
    args: [
      { kind: "ATTR", source: "TENANT", name: "tenant_id" },
      { kind: "LITERAL", type: "STRING", value: "acme" },
    ],
  };
  const parent = scopedExpression(parentExpression, { scope_id: "parent" });
  const negatedScope = scopedExpression({
    op: "AND",
    args: canonicalSort([parentExpression, { op: "NOT", args: [structuredClone(parentExpression)] }]),
  }, { scope_id: "child" });
  const identityScope = scopedExpression(parentExpression, { scope_id: "child" });
  const withRuleScope = (dataScope) => {
    const request = structuredClone(allow);
    for (const rule of request.value.rules) {
      if (rule.effect !== "ALLOW") continue;
      rule.data_scope = dataScope;
      rule.required_features = canonicalSort([...new Set([...rule.required_features, ...dataScope.required_features])]);
    }
    request.value = resealBundle(request.value);
    return request;
  };
  const parentBaseline = { ...baseline, data_scope: parent, data_scope_digest: parent.scope_digest };

  assertRejected(
    execute({ ...withRuleScope(negatedScope), authorization_baseline: parentBaseline }),
    "policy_decision",
    "forbidden",
  );
  assertRejected(
    execute({ ...withRuleScope(identityScope), authorization_baseline: parentBaseline }),
    "policy_decision",
    "forbidden",
  );

  // A byte-identical element of a logical unordered set is a structural rejection.
  const duplicated = structuredClone(allow);
  duplicated.value.effective_actions.push(structuredClone(duplicated.value.effective_actions[0]));
  assertRejected(execute(duplicated), "policy_decision", "invalid_request");

  // A conflicting body for one action identity stays the rank 8 relation.
  const conflicting = structuredClone(allow);
  const other = structuredClone(conflicting.value.effective_actions[0]);
  other.effective_max_stale_ms += 1;
  conflicting.value.effective_actions.push(resealedAction(other));
  conflicting.value = resealBundle(conflicting.value);
  assertRejected(execute(conflicting), "policy_decision", "integrity_error");
});
