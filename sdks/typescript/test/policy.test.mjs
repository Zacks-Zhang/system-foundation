import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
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
import { parseJson, topLevelOperationIdentity } from "../dist/raw.js";

const effects = [
  "business_write",
  "grant_consumption",
  "permit_issuance",
  "success_audit",
  "external_send",
];
const STAGE = "S05-03";
const stageOperations = generatedCatalog.policy_operation_registry.stage_allowlists[STAGE];
const policyVectors = JSON.parse(readFileSync(new URL("../../../contract/generated/vectors/policy.json", import.meta.url), "utf8"));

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

test("public request and result schemas cover an exact ten-operation stage allowlist", () => {
  const fromInventory = generatedCatalog.policy_operation_inventory
    .filter((entry) => ["S05-02", STAGE].includes(entry.implemented_in_stage))
    .map((entry) => entry.operation)
    .sort();
  assert.equal(stageOperations.length, 10);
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
    .filter((entry) => !["S05-02", STAGE].includes(entry.implemented_in_stage))
    .map((entry) => entry.operation)) {
    assertRejected(execute({ operation, value: {} }), operation, "invalid_request");
  }
  assert.equal(generatedCatalog.policy_operation_inventory.filter((entry) => !["S05-02", STAGE].includes(entry.implemented_in_stage)).length, 8);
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
