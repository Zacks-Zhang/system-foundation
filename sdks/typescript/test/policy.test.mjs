import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  attenuateAuthorizationScope,
  authorizationScopeDigest,
  validateAuthorizationScope,
} from "../dist/context-envelope.js";
import { generatedCatalog } from "../dist/_generated/index.js";
import { delegationBodyDigest, signDelegation } from "../dist/identity-context.js";
import { runPolicyOperation } from "../dist/index.js";
import {
  compileDataScope,
  compilePolicyBundle,
  compilePolicyFragment,
  evaluatePolicyBundle,
  evaluatePolicyExpr,
  normalizePolicyExpr,
  policyCompositionMaterial,
  policyFragmentDigest,
  policyRbacInputsMaterial,
  policyRbacInputsDigest,
  policySourceMaterial,
  rbacInputDigest,
  runDataScopedQuery,
  validateDataScope,
  validateDelegationConstraints,
  validateHookExpression,
  validatePolicyBundle,
  validatePolicyExpr,
  validatePolicyHead,
  validatePolicyScope,
  validateRoleDefinition,
} from "../dist/policy.js";
import { canonicalize, canonicalHex } from "../dist/json.js";

const packageRoot = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const repositoryRoot = path.resolve(packageRoot, "../..");
const contextVectors = JSON.parse(readFileSync(
  path.join(repositoryRoot, "contract/generated/vectors/context-envelope.json"),
  "utf8",
));
const identityVectors = JSON.parse(readFileSync(
  path.join(repositoryRoot, "contract/generated/vectors/identity-context.json"),
  "utf8",
));
const policyVectors = JSON.parse(readFileSync(
  path.join(repositoryRoot, "contract/generated/vectors/policy.json"),
  "utf8",
));
const authorizationVector = contextVectors.vectors.find(
  (vector) => vector.operation === "authorization_scope_validate" && vector.expected.accepted,
);
const delegationVector = identityVectors.vectors.find(
  (vector) => vector.operation === "delegation_validate" && vector.expected.accepted,
);
assert.ok(authorizationVector);
assert.ok(delegationVector);

const ZERO_DIGEST = "sha256:" + "0".repeat(64);
const DUMMY_SIGNATURE = "e30.e30.AA";
const PRIVATE_JWK = {
  crv: "Ed25519",
  d: "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A",
  kty: "OKP",
  x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
};
const ACTION = authorizationVector.input.effective_action.action;
const RESOURCE_TYPE = authorizationVector.input.effective_action.resource_type;
const NOW = "2024-01-01T00:00:30.000Z";

function domainDigest(domain, value) {
  const hash = createHash("sha256");
  hash.update(domain, "utf8");
  hash.update(Uint8Array.of(0));
  hash.update(canonicalize(value));
  return "sha256:" + hash.digest("hex");
}

function scope(type) {
  if (type === "GLOBAL") {
    return { scope_type: "GLOBAL", tenant_id: null, caller_id: null, scope_key: "global" };
  }
  if (type === "TENANT") {
    return { scope_type: "TENANT", tenant_id: "tenant-doc", caller_id: null, scope_key: "tenant:tenant-doc" };
  }
  return {
    scope_type: "CALLER",
    tenant_id: "tenant-doc",
    caller_id: "caller-doc",
    scope_key: "caller:tenant-doc:caller-doc",
  };
}

function tenantExpression() {
  return {
    op: "EQ",
    args: [
      { kind: "ATTR", source: "TENANT", name: "tenant_id" },
      { kind: "LITERAL", type: "STRING", value: "tenant-doc" },
    ],
  };
}

function callerExpression() {
  return {
    op: "EQ",
    args: [
      { kind: "ATTR", source: "CALLER", name: "caller_id" },
      { kind: "LITERAL", type: "STRING", value: "caller-doc" },
    ],
  };
}

function dataScope(expressionValue = tenantExpression(), scopeId = "scope-tenant") {
  const body = {
    scope_id: scopeId,
    resource_type: RESOURCE_TYPE,
    expression: expressionValue,
    required_features: [],
    attribute_schema_digest: ZERO_DIGEST,
    policy_revision: "7",
  };
  return {
    ...body,
    scope_digest: domainDigest(generatedCatalog.data_scope_digest_domain, body),
  };
}

function directRule(effect, sourceScope) {
  return {
    rule_id: "rule-" + sourceScope.scope_type.toLowerCase() + "-" + effect.toLowerCase(),
    rule_revision: "7",
    rule_origin: "DIRECT",
    effect,
    principal_selector: null,
    module_ids: [],
    actions: [ACTION],
    resource_types: [RESOURCE_TYPE],
    conditions: null,
    data_scope: null,
    field_projection: null,
    approval_template_id: effect === "APPROVAL_REQUIRED" ? "template-one" : null,
    approval_template_revision: effect === "APPROVAL_REQUIRED" ? "1" : null,
    source_role_binding_id: null,
    source_role_binding_revision: null,
    source_role_definition_revision: null,
    source_permission_id: null,
    source_scope: sourceScope,
    source_revision: "7",
    source_digest: ZERO_DIGEST,
    not_before: null,
    expires_at: null,
    required_features: [],
  };
}

function policyBundle(effects) {
  const scopes = [scope("GLOBAL"), scope("TENANT"), scope("CALLER")];
  const fragments = scopes.map((sourceScope, index) => ({
    scope: sourceScope,
    policy_revision: "7",
    rules: [directRule(effects[index], sourceScope)],
    effective_actions: index === 0 ? [structuredClone(authorizationVector.input.effective_action)] : [],
  }));
  const rbacInputs = scopes.map((sourceScope) => ({
    scope: sourceScope,
    role_definitions: [],
    role_bindings: [],
  }));
  const dependencies = fragments.map((fragment, index) => ({
    scope: fragment.scope,
    revision: fragment.policy_revision,
    digest: policyFragmentDigest(fragment),
    rbac_input_digest: rbacInputDigest({
      scope: rbacInputs[index].scope,
      roleDefinitions: [],
      roleBindings: [],
    }),
  }));
  const inputWindow = {
    not_before: "2024-01-01T00:00:00.000Z",
    valid_until: "2024-01-01T00:05:00.000Z",
    max_stale_ms: 300000,
  };
  return compilePolicyBundle({
    schema: "omni.foundation.policy-compile-input.v1",
    contract_version: "1.0",
    bundle_id: "bundle-caller",
    scope: scope("CALLER"),
    policy_revision: "7",
    created_at: NOW,
    not_before: inputWindow.not_before,
    valid_until: inputWindow.valid_until,
    max_stale_ms: inputWindow.max_stale_ms,
    rbac_compiler_owner: "foundation",
    rbac_compiler_version: "rbac-to-policy.v1",
    rbac_compiler_revision: "9",
    fragments,
    policy_dependencies: dependencies,
    rbac_inputs: rbacInputs,
    input_windows: [inputWindow],
    manifest_actions: {
      [ACTION]: authorizationVector.input.effective_action.manifest_digest,
    },
    content_signatures: [DUMMY_SIGNATURE],
  }).value;
}

function policyEnvironment() {
  return {
    tenant: { tenant_id: "tenant-doc" },
    caller: { caller_id: "caller-doc", client_id: "client-doc" },
    actor: {
      actor_kind: "END_USER",
      user_id: "user-doc",
      membership_id: "membership-doc",
      org_unit_ids: ["org-doc"],
      membership_active: true,
    },
    principal: { principal_digest: "sha256:" + "a".repeat(64) },
    request: {
      action: ACTION,
      resource_type: RESOURCE_TYPE,
      operation_digest: "sha256:" + "2".repeat(64),
      request_id: "request-doc",
    },
    resource_attribute: { owner_id: "user-doc", tags: ["alpha", "beta"] },
    resource_instance: { digest: "sha256:" + "1".repeat(64) },
    effective_now: NOW,
  };
}

test("PolicyScope and PolicyExpr enforce exact variants and fail closed", () => {
  assert.deepEqual(validatePolicyScope(scope("GLOBAL")), scope("GLOBAL"));
  assert.deepEqual(validatePolicyScope(scope("TENANT")), scope("TENANT"));
  assert.deepEqual(validatePolicyScope(scope("CALLER")), scope("CALLER"));
  assert.throws(
    () => validatePolicyScope({ ...scope("TENANT"), caller_id: "caller-doc" }),
    (error) => error.error_code === "invalid_request",
  );

  const expression = normalizePolicyExpr({
    op: "AND",
    args: [callerExpression(), tenantExpression()],
  });
  assert.equal(evaluatePolicyExpr(expression, policyEnvironment()), true);
  assert.equal(validateHookExpression({ operator: "TRUE" }).operator, "TRUE");
  assert.deepEqual(validateHookExpression(expression), expression);
  assert.throws(
    () => validateHookExpression({ op: "ALL", args: [] }),
    (error) => error.error_code === "invalid_request",
  );
  assert.throws(
    () => validatePolicyExpr({
      op: "AND",
      args: [
        { kind: "LITERAL", type: "BOOLEAN", value: true },
        { kind: "LITERAL", type: "BOOLEAN", value: false },
      ],
    }),
    (error) => error.error_code === "invalid_request",
  );
  assert.throws(
    () => validatePolicyExpr({
      op: "EQ",
      args: [
        { kind: "ATTR", source: "TENANT", name: "tenant_id" },
        { kind: "LITERAL", type: "NUMBER", value: 1 },
      ],
    }),
    (error) => error.error_code === "invalid_request",
  );
});

test("all language-neutral Policy vectors execute through the public API", () => {
  assert.equal(policyVectors.vectors.length, 54);
  for (const vector of policyVectors.vectors) {
    const result = runPolicyOperation(vector.operation, vector.input.value);
    assert.deepEqual(Object.keys(result).sort(), ["accepted", "canonical_hex", "digest", "error_code"]);
    assert.equal(result.accepted, vector.expected.accepted, vector.vector_id);
    assert.equal(result.error_code, vector.expected.error_code, vector.vector_id);
    for (const field of ["canonical_hex", "digest"]) {
      if (Object.hasOwn(vector.expected, field)) {
        assert.equal(result[field], vector.expected[field], vector.vector_id + ":" + field);
      }
    }
  }
});

test("DataScope compiles before any executor can run", () => {
  const value = dataScope();
  const options = {
    fieldMapping: { digest: ZERO_DIGEST, fields: {} },
    resourceAttributeTypes: {},
    availableFeatures: [],
    expectedResourceType: RESOURCE_TYPE,
    expectedPolicyRevision: "7",
  };
  let calls = 0;
  const plan = runDataScopedQuery(value, options, "list", (compiled) => {
    calls += 1;
    assert.deepEqual(compiled.operations, ["list"]);
    return compiled.scope_digest;
  });
  assert.equal(plan, value.scope_digest);
  assert.equal(calls, 1);

  calls = 0;
  assert.throws(
    () => runDataScopedQuery(value, {
      ...options,
      fieldMapping: { digest: "sha256:" + "9".repeat(64), fields: {} },
    }, "list", () => {
      calls += 1;
    }),
    (error) => error.error_code === "integrity_error",
  );
  assert.equal(calls, 0);
  assert.throws(
    () => compileDataScope(value, {
      ...options,
      expectedResourceType: "urn:omni:resource:documents:other",
      operations: ["list"],
    }),
    (error) => error.error_code === "invalid_request",
  );
});

test("RBAC compilation is deterministic and filters inactive bindings", () => {
  const role = {
    role_id: "reader",
    role_revision: "4",
    scope: scope("TENANT"),
    state: "ACTIVE",
    permissions: [{
      permission_id: "read-document",
      actions: [ACTION],
      resource_types: [RESOURCE_TYPE],
      conditions: null,
      data_scope: null,
      field_projection: null,
    }],
    not_before: null,
    expires_at: null,
  };
  assert.doesNotThrow(() => validateRoleDefinition(role));
  const activeBinding = {
    role_binding_id: "binding-active",
    role_binding_revision: "5",
    role_id: "reader",
    role_definition_revision: "4",
    scope: scope("TENANT"),
    state: "ACTIVE",
    principal_selector: { kind: "USER_ID", value: "user-doc" },
    not_before: null,
    expires_at: null,
  };
  const inactiveBinding = {
    ...activeBinding,
    role_binding_id: "binding-inactive",
    state: "DISABLED",
  };
  const first = compilePolicyFragment({
    scope: scope("TENANT"),
    policyRevision: "7",
    roleDefinitions: [role],
    roleBindings: [activeBinding, inactiveBinding],
    effectiveActions: [authorizationVector.input.effective_action],
    effectiveNow: NOW,
  });
  const second = compilePolicyFragment({
    scope: scope("TENANT"),
    policyRevision: "7",
    roleDefinitions: [role],
    roleBindings: [inactiveBinding, activeBinding],
    effectiveActions: [authorizationVector.input.effective_action],
    effectiveNow: NOW,
  });
  assert.equal(first.digest, second.digest);
  assert.equal(first.value.rules.length, 1);
  assert.equal(first.value.rules[0].rule_origin, "ROLE_BINDING");
  assert.equal(first.value.rules[0].effect, "ALLOW");
  assert.match(first.value.rules[0].rule_id, /^rb-[0-9a-f]{64}$/);
});

test("PolicyBundle applies DENY precedence and approval is not ALLOW", () => {
  const denyBundle = policyBundle(["DENY", "ALLOW", "APPROVAL_REQUIRED"]);
  const denied = evaluatePolicyBundle(denyBundle, {
    environment: policyEnvironment(),
    effectiveNow: NOW,
  });
  assert.equal(denied.decision, "DENY");

  const approvalBundle = policyBundle(["ALLOW", "ALLOW", "APPROVAL_REQUIRED"]);
  const approval = evaluatePolicyBundle(approvalBundle, {
    environment: policyEnvironment(),
    effectiveNow: NOW,
  });
  assert.equal(approval.decision, "APPROVAL_REQUIRED");
  assert.equal(approval.output.approval_required, true);
});

test("PolicyHead accepts monotonic advance and rejects rollback", () => {
  const bundle = policyBundle(["ALLOW", "ALLOW", "ALLOW"]);
  const base = {
    schema: "omni.foundation.policy-head.v1",
    contract_version: "1.0",
    scope: bundle.scope,
    head_revision: "1",
    policy_revision: bundle.policy_revision,
    content_digest: bundle.content_digest,
    rbac_compiler_owner: bundle.rbac_compiler_owner,
    rbac_compiler_version: bundle.rbac_compiler_version,
    rbac_compiler_revision: bundle.rbac_compiler_revision,
    composition_digest: bundle.composition_digest,
    policy_dependencies: bundle.policy_dependencies,
    revocation_cursor: "rev:caller:tenant-doc:caller-doc:1",
    updated_at: NOW,
    head_signatures: [DUMMY_SIGNATURE],
  };
  const first = {
    ...base,
    head_digest: domainDigest(
      generatedCatalog.policy_head_digest_domain,
      Object.fromEntries(Object.entries(base).filter(([key]) => key !== "head_signatures")),
    ),
  };
  assert.equal(validatePolicyHead(first).digest, first.head_digest);
  const secondBase = {
    ...first,
    head_revision: "2",
    revocation_cursor: "rev:caller:tenant-doc:caller-doc:2",
  };
  const second = {
    ...secondBase,
    head_digest: domainDigest(
      generatedCatalog.policy_head_digest_domain,
      Object.fromEntries(Object.entries(secondBase).filter(([key]) => key !== "head_digest" && key !== "head_signatures")),
    ),
  };
  assert.equal(validatePolicyHead(second, { previous: first }).digest, second.head_digest);
  const rollback = {
    ...second,
    head_revision: "3",
    revocation_cursor: "rev:caller:tenant-doc:caller-doc:0",
  };
  rollback.head_digest = domainDigest(
    generatedCatalog.policy_head_digest_domain,
    Object.fromEntries(Object.entries(rollback).filter(([key]) => key !== "head_digest" && key !== "head_signatures")),
  );
  assert.throws(
    () => validatePolicyHead(rollback, { previous: second }),
    (error) => error.error_code === "revision_conflict",
  );
});

test("Delegation and AuthorizationScope validate non-null DataScope pairs and narrowing", () => {
  const grantBody = structuredClone(delegationVector.input.grants[0]);
  delete grantBody.grant_digest;
  delete grantBody.proofs;
  grantBody.resource_constraints = tenantExpression();
  grantBody.data_scope = dataScope();
  grantBody.data_scope_digest = grantBody.data_scope.scope_digest;
  const grant = signDelegation(grantBody, {
    privateKeyJwk: PRIVATE_JWK,
    kid: "delegation-root-test1",
    typ: "omni-foundation-delegation-grant+jws",
  });
  assert.doesNotThrow(() => delegationBodyDigest(grant));
  assert.doesNotThrow(() => validateDelegationConstraints(
    tenantExpression(),
    dataScope(),
    dataScope().scope_digest,
  ));
  assert.throws(
    () => validateDelegationConstraints(tenantExpression(), dataScope(), ZERO_DIGEST),
    (error) => error.error_code === "integrity_error",
  );

  const parent = structuredClone(authorizationVector.input.value);
  parent.data_scope = dataScope();
  parent.data_scope_digest = parent.data_scope.scope_digest;
  const options = {
    effectiveAction: authorizationVector.input.effective_action,
    resourceDescriptor: authorizationVector.input.resource_descriptor,
    declaredFields: authorizationVector.input.declared_fields,
    expectedResourceInstanceDigest: parent.resource.selector.resource_instance_digest,
  };
  const parentDigest = authorizationScopeDigest(parent, options);
  const extra = {
    op: "EQ",
    args: [
      { kind: "ATTR", source: "CALLER", name: "caller_id" },
      { kind: "LITERAL", type: "STRING", value: "caller-doc" },
    ],
  };
  const narrowedExpression = normalizePolicyExpr({
    op: "AND",
    args: [parent.data_scope.expression, extra],
  });
  const child = structuredClone(parent);
  child.parent_scope_digest = parentDigest;
  child.data_scope = dataScope(narrowedExpression);
  child.data_scope_digest = child.data_scope.scope_digest;
  assert.doesNotThrow(() => validateAuthorizationScope(child, options));
  assert.equal(attenuateAuthorizationScope(parent, child, options).value.data_scope_digest, child.data_scope_digest);

  const expanded = structuredClone(child);
  expanded.data_scope = dataScope(callerExpression());
  expanded.data_scope_digest = expanded.data_scope.scope_digest;
  assert.throws(
    () => attenuateAuthorizationScope(parent, expanded, options),
    (error) => error.error_code === "forbidden",
  );
});
