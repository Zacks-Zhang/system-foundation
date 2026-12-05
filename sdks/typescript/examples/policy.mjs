import { canonicalize, executePolicyOperation } from "../dist/index.js";
import { createHash } from "node:crypto";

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

// S05-04: DIRECT rule source digest -> fragment digest -> bundle compile ->
// self validation (SELF_ONLY) -> provenance validation (PROVENANCE).
const domainDigest = (domain, value) =>
  `sha256:${createHash("sha256").update(domain, "ascii").update("\u0000").update(canonicalize(value)).digest("hex")}`;
const sorted = (values) => [...values].sort((left, right) => Buffer.compare(canonicalize(left), canonicalize(right)));
const descriptor = requests.policy_rbac_compile.effective_actions[0];
const directRule = (scope) => ({
  rule_id: `direct-${scope.scope_type.toLowerCase()}`,
  rule_revision: "1",
  rule_origin: "DIRECT",
  effect: "ALLOW",
  principal_selector: null,
  actions: ["urn:omni:action:acme.report:read"],
  resource_types: ["urn:omni:resource:acme.report:report"],
  conditions: null,
  data_scope: null,
  field_projection: null,
  approval_template_id: null,
  approval_template_revision: null,
  source_role_binding_id: null,
  source_role_binding_revision: null,
  source_role_definition_revision: null,
  source_permission_id: null,
  source_scope: scope,
  source_revision: "1",
  source_digest: null,
  not_before: null,
  expires_at: null,
  required_features: [],
  module_ids: [],
});
const s05_04Scopes = [globalPolicyScope, tenantPolicyScope, policyScope];
const fragments = [];
const rbacInputs = [];
const dependencies = [];
for (const scope of s05_04Scopes) {
  const rule = directRule(scope);
  // A DIRECT rule cannot carry its own digest: the supplied placeholder is
  // excluded from the preimage and the result digest is the authority.
  rule.source_digest = `sha256:${"0".repeat(64)}`;
  const source = invoke({
    operation: "policy_source_digest",
    source_kind: "DIRECT",
    scope,
    role_definition: null,
    role_binding: null,
    permission: null,
    direct_rule: { ...rule, module_ids: undefined },
    resource_attribute_type_map: {},
  });
  if (!source.accepted) throw new Error(JSON.stringify(source));
  rule.source_digest = source.digest;
  const fragment = { scope, policy_revision: "1", rules: [rule], effective_actions: [descriptor] };
  const fragmentResult = invoke({ operation: "policy_fragment_digest", value: fragment });
  if (!fragmentResult.accepted) throw new Error(JSON.stringify(fragmentResult));
  const role = roleDefinition(scope);
  const binding = roleBinding(scope);
  fragments.push(fragment);
  rbacInputs.push({ scope, role_definitions: [role], role_bindings: [binding] });
  dependencies.push({
    scope,
    revision: "1",
    digest: fragmentResult.digest,
    rbac_input_digest: domainDigest("omni.foundation.rbac-input.v1", {
      role_bindings: sorted([binding]),
      role_definitions: sorted([role]),
    }),
  });
}
const window = { not_before: "2026-11-25T00:00:00.000Z", valid_until: "2026-11-26T00:00:00.000Z", max_stale_ms: 1000 };
const compiled = invoke({
  operation: "policy_bundle_compile",
  value: {
    schema: "omni.foundation.policy-compile-input.v1",
    contract_version: "1.0",
    bundle_id: "bundle-example",
    scope: policyScope,
    policy_revision: "1",
    created_at: "2026-11-25T00:00:00.000Z",
    ...window,
    rbac_compiler_owner: "foundation",
    rbac_compiler_version: "rbac-to-policy.v1",
    rbac_compiler_revision: "1",
    fragments,
    policy_dependencies: dependencies,
    rbac_inputs: rbacInputs,
    input_windows: [window],
    manifest_actions: { [descriptor.action]: descriptor.manifest_digest },
    resource_attribute_types: ["urn:omni:resource:acme.report:report"],
    resource_attribute_type_map: {},
    content_signatures: ["A.B.C"],
    effective_now: "2026-11-25T12:00:00.000Z",
  },
});
if (!compiled.accepted) throw new Error(JSON.stringify(compiled));
const bundle = JSON.parse(Buffer.from(compiled.canonical_hex, "hex").toString("utf8"));
const selfValidated = invoke({ operation: "policy_bundle_self_validate", value: bundle });
const context = {
  schema: "omni.foundation.policy-bundle-validation-context.v1",
  contract_version: "1.0",
  bundle,
  fragments,
  rbac_inputs: rbacInputs,
  manifest_actions: { [descriptor.action]: descriptor.manifest_digest },
  resource_attribute_types: ["urn:omni:resource:acme.report:report"],
  resource_attribute_type_map: {},
  available_features: [],
  input_windows: [window],
  effective_now: "2026-11-25T12:00:00.000Z",
};
const provenanceValidated = invoke({ operation: "policy_bundle_provenance_validate", value: context });
const stale = invoke({
  operation: "policy_bundle_provenance_validate",
  value: { ...context, effective_now: "2026-11-26T00:00:00.000Z" },
});
const unknownFeature = invoke({
  operation: "policy_bundle_self_validate",
  value: { ...bundle, required_features: ["future-unsafe-v1"] },
});
const removedAlias = invoke({ operation: "policy_bundle_validate", value: bundle });
console.log(JSON.stringify({
  s05_04: {
    policy_bundle_compile: { accepted: compiled.accepted, digest: compiled.digest, suppressed_effects: compiled.suppressed_effects },
    policy_bundle_self_validate: { accepted: selfValidated.accepted, proof_kind: selfValidated.proof_kind, digest: selfValidated.digest },
    policy_bundle_provenance_validate: {
      accepted: provenanceValidated.accepted,
      proof_kind: provenanceValidated.proof_kind,
      proof_digest: provenanceValidated.provenance_proof?.proof_digest,
      source_digests: provenanceValidated.provenance_proof?.source_digests,
    },
    stale_effective_now: { accepted: stale.accepted, error_code: stale.error_code },
    unknown_feature: { accepted: unknownFeature.accepted, error_code: unknownFeature.error_code },
    removed_policy_bundle_validate: { operation: removedAlias.operation, accepted: removedAlias.accepted, error_code: removedAlias.error_code },
  },
  accepted,
  future_policy_decision: {
    accepted: future.accepted,
    error_code: future.error_code,
  },
}, null, 2));
