import { executePolicyOperation } from "../dist/index.js";

const invoke = (request) =>
  executePolicyOperation(new TextEncoder().encode(JSON.stringify(request)));

const scope = {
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
  scope_digest: "sha256:a956960a98eb2d0b746b211621718ab07abe4a30e1ede5baae6dba3bae17f8cf",
  scope_id: "ds-validate-tenant",
};

const policyScope = {
  scope_type: "CALLER",
  tenant_id: "acme",
  caller_id: "portal",
  scope_key: "caller:acme:portal",
};
const tenantPolicyScope = { scope_type: "TENANT", tenant_id: "acme", caller_id: null, scope_key: "tenant:acme" };
const globalPolicyScope = { scope_type: "GLOBAL", tenant_id: null, caller_id: null, scope_key: "global" };
const tenantCondition = {
  op: "EQ",
  args: [
    { kind: "ATTR", source: "TENANT", name: "tenant_id" },
    { kind: "LITERAL", type: "STRING", value: "acme" },
  ],
};
const permission = {
  permission_id: "read",
  actions: ["urn:omni:action:acme.report:read"],
  resource_types: ["urn:omni:resource:acme.report:report"],
  conditions: tenantCondition,
  data_scope: null,
  field_projection: null,
};
const roleDefinition = (policyScope) => ({
  role_id: "reader",
  role_revision: "1",
  scope: policyScope,
  state: "ACTIVE",
  permissions: [permission],
  not_before: null,
  expires_at: null,
});
const roleBinding = (policyScope) => ({
  role_binding_id: "bind-read",
  role_binding_revision: "1",
  role_id: "reader",
  role_definition_revision: "1",
  scope: policyScope,
  state: "ACTIVE",
  principal_selector: { kind: "USER_ID", value: "u1" },
  not_before: null,
  expires_at: null,
});

const requests = {
  data_scope_compile: {
    operation: "data_scope_compile",
    value: scope,
    field_mapping: { digest: scope.attribute_schema_digest, fields: {} },
    resource_attribute_types: {},
    available_features: [],
    expected_resource_type: scope.resource_type,
    expected_policy_revision: scope.policy_revision,
    operations: ["list"],
  },
  data_scope_digest: {
    operation: "data_scope_digest",
    value: scope,
    resource_attribute_type_map: {},
  },
  data_scope_validate: {
    operation: "data_scope_validate",
    value: scope,
    resource_attribute_type_map: {},
  },
  hook_expression_validate: {
    operation: "hook_expression_validate",
    value: true,
  },
  policy_composition_digest: {
    operation: "policy_composition_digest",
    scope: policyScope,
    rbac_compiler_owner: "foundation",
    rbac_compiler_version: "rbac-to-policy.v1",
    rbac_compiler_revision: "1",
    policy_dependencies: [globalPolicyScope, tenantPolicyScope, policyScope].map((dependencyScope, index) => ({
      scope: dependencyScope,
      revision: "1",
      digest: `sha256:${String(index).repeat(64)}`,
      rbac_input_digest: `sha256:${String(index + 4).repeat(64)}`,
    })),
  },
  policy_expr_validate: {
    operation: "policy_expr_validate",
    value: scope.expression,
  },
  policy_rbac_compile: {
    operation: "policy_rbac_compile",
    effective_now: "2026-11-25T00:00:00.000Z",
    policy_revision: "1",
    scope: policyScope,
    role_definitions: [roleDefinition(policyScope)],
    role_bindings: [roleBinding(policyScope)],
    effective_actions: [{
      schema: "omni.foundation.effective-action-descriptor.v1",
      contract_version: "1.0",
      action: "urn:omni:action:acme.report:read",
      resource_type: "urn:omni:resource:acme.report:report",
      declared_category: "LOCAL_READ",
      effective_category: "LOCAL_READ",
      effective_max_stale_ms: 1000,
      approval_template_id: null,
      approval_template_revision: null,
      oa_capability: null,
      approval_request_action: null,
      approval_request_field_projection: null,
      action_descriptor_digest: "sha256:013086a045f58615f742dbb4ce17ba25690c6e5f20faf409a3e60255ccaf73ec",
      manifest_digest: `sha256:${"2".repeat(64)}`,
      effective_revision: "1",
    }],
    resource_attribute_type_map: {},
  },
  policy_rbac_inputs_digest: {
    operation: "policy_rbac_inputs_digest",
    inputs: [globalPolicyScope, tenantPolicyScope].map((inputScope) => ({
      scope: inputScope,
      role_definitions: [roleDefinition(inputScope)],
      role_bindings: [roleBinding(inputScope)],
    })),
    resource_attribute_type_map: {},
  },
  policy_scope_validate: {
    operation: "policy_scope_validate",
    value: policyScope,
  },
  policy_source_digest: {
    operation: "policy_source_digest",
    source_kind: "ROLE_BINDING",
    scope: policyScope,
    role_definition: roleDefinition(policyScope),
    role_binding: roleBinding(policyScope),
    permission,
    direct_rule: null,
    resource_attribute_type_map: {},
  },
};

const accepted = Object.fromEntries(
  Object.entries(requests).map(([name, request]) => {
    const result = invoke(request);
    return [
      name,
      {
        accepted: result.accepted,
        digest: result.digest,
        suppressed_effects: result.suppressed_effects,
      },
    ];
  }),
);
const future = invoke({ operation: "policy_decision", value: {} });
console.log(JSON.stringify({
  accepted,
  future_policy_decision: {
    accepted: future.accepted,
    error_code: future.error_code,
  },
}, null, 2));
