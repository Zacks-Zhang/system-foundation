# S05 semantic oracle

This directory is an executable, test-only reference model. It is deliberately independent of Contract, Python SDK, and TypeScript SDK implementations. No production package includes these files or their fixtures.

## Fixture model

The document currently contains 91 cases: 28 accepted and 63 rejected. `case.schema.json` closes each case to an operation-bound `result_kind` discriminant and one of two expected projections:

- accepted: actual canonical JCS bytes, the result-bound digest (including the embedded DataScope digest where applicable), null error, and zero declared effects;
- rejected: null canonical bytes, null digest, one closed error code, and zero declared effects.

Every case also binds the exact input bytes as base64 to their SHA-256, one matrix reference, source references, a runtime coverage category, and a zero-side-effects assertion. Operation payloads, case/matrix documents, and the feature catalog share a strict decoder that rejects duplicate object members, non-standard constants, unsafe integers, oversized numeric lexemes, non-finite floats, underflow/overflow, and parser-recursion errors before typed construction or digest work. The closed result discriminants are bound one-to-one with the current operations. `matrix.json` records per-family coverage and exact case membership. It also anchors the case document and schema by SHA-256. `runner.py` freezes the matrix anchor so fixture edits require an explicit, reviewable source change.

## Semantic baseline

PolicyScope accepts only internally consistent GLOBAL, TENANT, and CALLER combinations. PolicyExpr uses a closed AST and deterministic structural and runtime budgets. STRING_SET values are canonicalized by the complete JCS bytes of each element. AND and OR require already canonical, unique operand order and reject automatic repair. Runtime evaluation enforces 4096 PolicyExpr instructions or 2048 DataScope instructions and a 10 ms deadline; the deadline is tested with an injected monotonic clock. DataScope raw expressions are checked iteratively over every dict/list before deepcopy or recursion: root depth is 0, maximum depth is 8, and the total container budget is 512. Unicode scalar strings are validated before UTF-8 work, feature-array members are type-checked before uniqueness, and revision text is capped at 20 canonical digits before integer conversion. JSON integers are limited to the safe integer range, numeric token lengths are frozen at 17 integer / 128 float characters, and all non-standard or non-representable numbers are closed. DataScope derives feature requirements from actual attribute sources and operators, validates supported features against the current generated catalog, and applies one exact `RESOURCE_ATTRIBUTE` mapping rule to validate, digest, and compile. `data_scope_validate` and `data_scope_digest` return the embedded `value.scope_digest`, not a second hash over the full object, and committed fixtures reject structurally valid input whose embedded digest was changed. Compile additionally requires `field_mapping.fields` to equal the same referenced-name set and supplied types.

`rbac_compile` accepts the exact object `{scope,policy_revision,evaluated_at,role_definitions,role_bindings}` and returns the exact projection `{fragment,rbac_input_digest}` with result kind `RBAC_COMPILATION`. A fragment is exactly `{scope,policy_revision,rules,effective_actions}`; this slice fixes `effective_actions` to the empty array because Manifest promotion is outside scope. Role and binding intervals are half-open (`not_before <= evaluated_at < expires_at`), and only ACTIVE, effective bindings referencing the exact same-scope ACTIVE role revision compile. Each binding and permission pair produces one `ROLE_BINDING` / `ALLOW` rule; arrays declared as sets are sorted before hashing, while PolicyExpr ordering remains closed and canonical. Disabled, revoked, expired, and not-yet-effective inputs appear in the input digest but never produce rules.

Every RoleBinding is relationally validated before state or time filtering. Its RoleDefinition must exist in the same scope at the exact declared revision, and the binding interval must be contained by the role interval. This applies equally to DISABLED, REVOKED, expired, future, and currently active bindings. The matrix covers all four states/timings combined with missing-role, revision-drift, cross-scope, and outside-role-validity defects; all sixteen reject with no output or effects. Relationally valid inactive/timing cases remain accepted, emit zero rules, and retain their complete inputs in `rbac_input_digest`.

General PolicyExpr feature derivation is separate from the DataScope source/operator map. All seven general sources and all seventeen operators are covered: actor, delegation, tenant, caller, and request have no feature dependency; resource-instance digest and resource-attribute features are declared explicitly, and every current operator requires no feature. Missing catalog features, unknown sources, unknown operators, and malformed operands raise the existing structured `invalid_request`. Three accepted RBAC fixtures exercise ACTOR, DELEGATION, and TIME_BEFORE conditions, preserve each condition object byte-for-byte in canonical JCS form, and produce `required_features: []`.

The accepted control copies the existing authoritative DataScope vector into one permission and verifies that the resulting rule preserves that object and derives `required_features` as the sorted union of the DataScope and condition requirements. Its three rules are also committed and tested in canonical JCS order.

Rule IDs are `rb-` plus the lowercase SHA-256 of `omni.foundation.rbac-rule-id.v1`, a NUL separator, and JCS of the scope key, binding identity/revision, role identity/definition revision, and permission ID. Every rule records the binding and permission provenance, copies the binding validity and permission semantics, and carries a `source_digest` over the source scope plus the exact role definition, binding, and permission. The ordered `RoleDefinition.permissions` declaration sequence is retained in the normalized role, source digests, input digest, and canonical output; only Wire-declared unordered collections such as rules are sorted. A committed original/reversed permission pair proves that order changes the input hash, source digests, fragment digest, and RBAC input digest while rule output remains canonically ordered. The fragment digest uses `omni.foundation.policy-fragment.v1`. The input digest covers the complete normalized single-element array `[{scope,role_definitions,role_bindings}]`, including inactive inputs, under `omni.foundation.rbac-input.v1`. The raw RBAC structure is bounded to depth 24 and 16,384 containers; a role has 1–1,024 permissions and a fragment has at most 4,096 rules. The committed matrix also includes field and relationship mutations, interval boundaries, permutations, inactive-input digest mutation, cross-scope and revision errors, invalid states, duplicate IDs, nested extra fields, and budget failures.

The oracle reports no side effects. It has no executor, repository handle, network client, policy writer, permit issuer, or audit writer.

## Commands

From the repository root:

```bash
PYTHONPATH=conformance uv run --project conformance --frozen pytest conformance/tests/test_policy_semantic_oracle.py
PYTHONPATH=conformance uv run --project conformance --frozen python -m policy.semantic_oracle.runner
```

## Boundaries

This is not production Policy or RBAC implementation. It does not cover multi-scope bundle composition, Manifest/effective-action promotion, PolicyHead/Decision evaluation, persistence, authentication, tenant resolution, SQL generation, data-store execution, HTTP transport, real services, L2/L3 interoperability, or production admission. The compile function consumes one test fixture scope; it is not a dispatcher, migration path, or signed policy publisher.
