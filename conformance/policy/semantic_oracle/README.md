# S05 semantic oracle

This directory is an executable, test-only reference model. It is deliberately independent of Contract, Python SDK, and TypeScript SDK implementations. No production package includes these files or their fixtures.

## Fixture model

`case.schema.json` closes each case to a `result_kind` discriminant and one of two expected projections:

- accepted: actual canonical JCS bytes, the result-bound digest (including the embedded DataScope digest where applicable), null error, and zero declared effects;
- rejected: null canonical bytes, null digest, one closed error code, and zero declared effects.

Every case also binds the exact input bytes as base64 to their SHA-256, one matrix reference, source references, a runtime coverage category, and a zero-side-effects assertion. Operation payloads, case/matrix documents, and the feature catalog share a strict decoder that rejects duplicate object members, non-standard constants, unsafe integers, oversized numeric lexemes, non-finite floats, underflow/overflow, and parser-recursion errors before typed construction or digest work. The closed result discriminants are bound one-to-one with the current operations. `matrix.json` records per-family coverage and exact case membership. It also anchors the case document and schema by SHA-256. `runner.py` freezes the matrix anchor so fixture edits require an explicit, reviewable source change. The current anchors are `cases.json` `sha256:8d920e8e91555211bf72bd0b115e8c8ae198cfb1a4a18b963ba865381a106019` and `runner.FROZEN_MATRIX_SHA256` `sha256:6b1ced1946e92aa6e861922a29319ba652dcc8b4c8c4c9251b7c5788269bde2b`.

## RBAC array-order contract

`array-order.json` and `array-order.schema.json` define a closed, test-only inventory of 26 RBAC-related array paths: 4 `ORDERED_PRESERVE` and 22 `UNORDERED_SORT`. The inventory covers the RBAC compile input, PolicyRbacInputs digest wrappers, `RoleDefinition.permissions`, `RolePermission.actions` and `resource_types`, PolicyExpr and DataScope collections, PolicyRule, PolicyFragment, PolicyBundle, and approval request field projection.

The absence of an explicit Wire `unordered` declaration means ordered. `permissions` therefore retains declaration order, while `actions`, `resource_types`, `module_ids` and `required_features` carry an explicit `x-unordered` declaration and are sorted before digesting; rule-container sorting only moves complete elements. Only `UNORDERED_SORT` paths use their declared sort key and dedupe/duplicate action. Each rule carries a semantic owner, selector, guard, source references, digest domains, length and uniqueness constraints, and output behavior.

Nine digest projection roots provide an explicit transitive closure for nested field sets, PolicyExpr, STRING_SET, DataScope features and rule/effective-action containers. Each array's digest domains are the exact inverse of those memberships, so deleting, adding or replacing any domain, path member or root fails. PolicyComposition's derived members are the union of the PolicyFragment closure and the single-scope RBAC-input closure embedded through each PolicyDependency; its independent digest test proves ordered sensitivity and unordered invariance across the full chain. `PolicyBundle.content_signatures` has an empty projection because the PolicyBundle content digest excludes signatures; it remains an ordered signature array.

Canonical duplicate actions use a generic schema/validator invariant: values-only actions require `unique=true, unique_by=null`, while identity actions require `unique=true` and a non-empty `unique_by`. `PolicyBundle.policy_dependencies` therefore declares `PRESERVE_ORDER_REJECT_DUPLICATE_IDENTITY` with `scope.scope_key`; exact duplicates and same-scope dependencies with different revisions or digests are rejected.

`PolicyRule.module_ids` and `PolicyRule.required_features` declare `SORT_AND_REJECT_DUPLICATE_VALUES` with `unique=true` and `unique_by=null`, matching the Wire machine block and the generated schema `uniqueItems=true`. They are sorted by complete-element RFC 8785 bytes and reject duplicate values; they are never silently deduplicated. `SORT_AND_DEDUPE` remains limited to the paths whose Wire text keeps set semantics: field projections, `AND`/`OR` operands, `STRING_SET` literals, `DataScope.required_features`, `PolicyBundle.required_features` and the rule/effective-action containers.

The manifest anchors are the Wire source `sha256:cf308a03461eed97891f97f4adc4d969cc1ffdc28af5a10bdabf562572b113a2`, the manifest file `sha256:88a06654868bc629491a21c40eb7e6cc5a223f37ba9e9a2959518ff11007406f`, the schema file `sha256:f585ed24354b66ad2e1045cb52742896473bc141adb5e91d5f546253ccc55e66`, the inventory `sha256:3f3d4e57ef473d7b27e95884c0ae9ad4d794945b69cc504a3d4dbfca7e37a2fd` and the frozen reviewed inventory `sha256:c7ffc2f22840920b2915d7c637b0dfac1e76cc3cff8948a9d856022b6f7b854d`.

A frozen reviewed inventory in the focused test is independent of the runtime-consumed manifest and pins every field, including exact JSON paths, constraints, selectors, canonical action/sort-key pairs, guards, output rules and minimal source references with quote hashes. It also freezes the exact 13-owner coverage boundary as a set. The design matrix is parsed and compared field by field, preventing synchronized manifest/anchor edits from certifying themselves.

`rbac.py` is a test-only, manifest-driven RBAC compiler. Every invocation strictly loads both merged contract files and rejects schema, inventory, source-anchor, coverage, selector, action/sort-pair or digest-closure drift. The compiler uses the manifest's generic actions and `unique_by` identities for all 26 paths, including `PolicyDependency` scope identity, rather than carrying a second classification table.

The compile path accepts GLOBAL, TENANT and CALLER-compatible single-scope input, normalizes roles and bindings, filters inactive or out-of-window inputs, rejects missing roles, cross-scope references and exact revision drift before filtering, and emits one `ALLOW` rule per active binding and ordered permission. It preserves `RoleDefinition.permissions`; `RolePermission.actions`, `RolePermission.resource_types` and the corresponding PolicyRule `actions`, `resource_types`, `module_ids` and `required_features` arrays are explicitly unordered and are sorted before digesting. PolicyExpr AND/OR operands and STRING_SET values, DataScope features, projection fields and PolicyFragment containers are canonicalized before digesting. Source, complete RBAC input and PolicyFragment digests remain independently recomputable.

Raw fragment, bundle, RBAC-input, rule, dependency and effective-action entry points use the same closed-field and normalization discipline as the compile input. The complete raw structure is walked iteratively against depth and container budgets before any deepcopy or recursive work. Missing and unknown fields, wrong types, malformed dependencies, empty or inconsistent descriptors, cross-scope relationships and digest drift are closed failures. Nested ordered arrays remain order-significant for source/fragment digests; nested unordered arrays normalize to stable bytes and digests. PolicyBundle recomputes its composition and content digests after recursive normalization.

Root arrays are closed to JSON arrays before any iteration, including fragment rules/effective actions, bundle dependencies/rules/effective actions/features/signatures, and RBAC role definitions/bindings. PolicyRule rejects non-ALLOW `ROLE_BINDING` rules and DIRECT revision/source drift. PolicyBundle validates rule windows against bundle validity, action-descriptor coverage and resource types, then independently recomputes both `manifest_set_digest` and the content digest.

The manifest set follows the exact Wire member order: deduplicate `{manifest_digest,action}` by the tuple `(manifest_digest,action)`, then hash an initial array of canonical objects in that tuple order. PolicyBundle builds action-to-rule and action-to-descriptor indexes before digesting. Rule-driven approval must promote the target descriptor to `CRITICAL_APPROVAL` with the same template/revision; every critical descriptor must have an independent request-action descriptor and ALLOW rule using the same resource type, with the request descriptor fixed at `FRESH_SENSITIVE` and no recursive approval.

Approval rule identities are keyed by `(source_scope.scope_key, rule_id)`, matching `PolicyBundle.rules.unique_by`. A request rule in GLOBAL may reuse the target tenant rule's `rule_id` because the full identities differ; target and request actions sharing the same complete identity remain one non-independent rule and fail graph closure.

The RBAC matrix includes accepted controls, an inactive-filter case, a DataScope/provenance case, unordered permutation invariance, ordered digest sensitivity, duplicate identities, missing/cross-scope relations, revision drift, closed-field failure, digest tamper and fanout rejection. All rejected results are structured, have null canonical/digest output and declare zero effects. The complete matrix now contains 62 cases: 19 accepted and 43 rejected.

The design entry is `docs/design/foundation/s05-rbac-array-order-design.md`. Run the focused test from the repository root:

```bash
uv run --project conformance --frozen pytest conformance/tests/test_rbac_array_order_contract.py
```

This directory remains test-only and absent from production packages. The compiler is a reference oracle for single-scope RBAC-to-PolicyFragment behavior, not a production normalizer, dispatcher, PolicyBundle publisher, Decision engine, persistence adapter, real authentication/tenancy, HTTP service, L2/L3 profile, or admission-control implementation. Those paths are **UNCOVERED**.

## Semantic baseline

PolicyScope accepts only internally consistent GLOBAL, TENANT, and CALLER combinations. PolicyExpr uses a closed AST and deterministic structural and runtime budgets. STRING_SET values are canonicalized by the complete JCS bytes of each element. The standalone PolicyExpr validator requires already canonical, unique operand order and rejects automatic repair; the RBAC compiler canonicalizes its raw operands before invoking that validator. Runtime evaluation enforces 4096 PolicyExpr instructions or 2048 DataScope instructions and a 10 ms deadline; the deadline is tested with an injected monotonic clock. DataScope raw expressions are checked iteratively over every dict/list before deepcopy or recursion: root depth is 0, maximum depth is 8, and the total container budget is 512. Unicode scalar strings are validated before UTF-8 work, feature-array members are type-checked before uniqueness, and revision text is capped at 20 canonical digits before integer conversion. JSON integers are limited to the safe integer range, numeric token lengths are frozen at 17 integer / 128 float characters, and all non-standard or non-representable numbers are closed. DataScope derives feature requirements from actual attribute sources and operators, validates supported features against the current generated catalog, and applies one exact `RESOURCE_ATTRIBUTE` mapping rule to validate, digest, and compile. `data_scope_validate` and `data_scope_digest` return the embedded `value.scope_digest`, not a second hash over the full object, and committed fixtures reject structurally valid input whose embedded digest was changed. Compile additionally requires `field_mapping.fields` to equal the same referenced-name set and supplied types.

The oracle reports no side effects. It has no executor, repository handle, network client, policy writer, permit issuer, or audit writer.

## Commands

From the repository root:

```bash
PYTHONPATH=conformance uv run --project conformance --frozen pytest conformance/tests/test_policy_semantic_oracle.py
PYTHONPATH=conformance uv run --project conformance --frozen python -m policy.semantic_oracle.runner
```

## Boundaries

This is not production Policy implementation. It covers test-only single-scope RBAC synthesis and PolicyFragment provenance only. Multi-scope compilation/runtime, production PolicyBundle publication, Decision evaluation, policy heads and conflicts, persistence, authentication, tenant resolution, SQL generation, data-store execution, HTTP transport, real services, L2/L3 interoperability, and production admission remain **UNCOVERED**.
