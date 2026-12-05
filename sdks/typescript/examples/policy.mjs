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
  policy_expr_validate: {
    operation: "policy_expr_validate",
    value: scope.expression,
  },
  policy_scope_validate: {
    operation: "policy_scope_validate",
    value: {
      scope_type: "CALLER",
      tenant_id: "acme",
      caller_id: "portal",
      scope_key: "caller:acme:portal",
    },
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
