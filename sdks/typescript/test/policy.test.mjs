import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";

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
import { parseJson } from "../dist/raw.js";

const effects = [
  "business_write",
  "grant_consumption",
  "permit_issuance",
  "success_audit",
  "external_send",
];
const stageOperations = generatedCatalog.policy_operation_registry.stage_allowlists["S05-02"];

const ajv = new Ajv2020({ allErrors: true, ownProperties: true, strict: false, validateFormats: true });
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
]) ajv.addKeyword({ keyword, code: () => undefined });
const validateRequest = ajv.compile(policyOperationRequestSchema);
const validateResult = ajv.compile(policyOperationResultSchema);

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

test("public request and result schemas cover an exact six-operation stage allowlist", () => {
  const fromInventory = generatedCatalog.policy_operation_inventory
    .filter((entry) => entry.implemented_in_stage === "S05-02")
    .map((entry) => entry.operation);
  assert.equal(stageOperations.length, 6);
  assert.deepEqual(stageOperations, fromInventory);
  assert.equal(generatedCatalog.policy_operation_inventory.length, 18);
  assert.equal(policyOperationRequestSchema.oneOf.length, 18);
  assert.equal(policyOperationResultSchema.oneOf.length, 18);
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

test("policy_expr_validate enforces types, caller ordering and local limits", () => {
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

test("hook_expression_validate accepts the closed boolean true form", () => {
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

test("data_scope_validate covers exact type maps and canonical STRING_SET ordering", () => {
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
    parseJson(Buffer.from("9007199254740991.0"), { strictMathematicalIntegers: true }),
    9007199254740991,
  );
  assert.equal(
    parseJson(Buffer.from("-9007199254740991e0"), { strictMathematicalIntegers: true }),
    -9007199254740991,
  );
  assert.equal(parseJson(Buffer.from("1e30")), 1e30);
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

test("duplicate raw members and future operations fail closed with zero side effects", () => {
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

  const future = execute({ operation: "policy_decision", value: {} });
  assertRejected(future, "policy_decision", "invalid_request");
  for (const operation of generatedCatalog.policy_operation_inventory
    .filter((entry) => entry.implemented_in_stage !== "S05-02")
    .map((entry) => entry.operation)) {
    assertRejected(execute({ operation, value: {} }), operation, "invalid_request");
  }
});
