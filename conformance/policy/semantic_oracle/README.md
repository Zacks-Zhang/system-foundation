# S05 semantic oracle

This directory is an executable, test-only reference model. It is deliberately independent of Contract, Python SDK, and TypeScript SDK implementations. No production package includes these files or their fixtures.

## Fixture model

`case.schema.json` closes each case to a `result_kind` discriminant and one of two expected projections:

- accepted: actual canonical JCS bytes, the result-bound digest (including the embedded DataScope digest where applicable), null error, and zero declared effects;
- rejected: null canonical bytes, null digest, one closed error code, and zero declared effects.

Every case also binds the exact input bytes as base64 to their SHA-256, one matrix reference, source references, a runtime coverage category, and a zero-side-effects assertion. Result discriminants cover the current PolicyScope, PolicyExpr, DataScope value, DataScope digest, and DataScope plan outcomes and reserve closed relation, RBAC, bundle, and decision variants without creating placeholder cases. `matrix.json` records per-family coverage and exact case membership. It also anchors the case document and schema by SHA-256. `runner.py` freezes the matrix anchor so fixture edits require an explicit, reviewable source change.

## Semantic baseline

PolicyScope accepts only internally consistent GLOBAL, TENANT, and CALLER combinations. PolicyExpr uses a closed AST and deterministic structural and runtime budgets. STRING_SET values are canonicalized by the complete JCS bytes of each element. AND and OR require already canonical, unique operand order and reject automatic repair. Runtime evaluation enforces 4096 PolicyExpr instructions or 2048 DataScope instructions and a 10 ms deadline; the deadline is tested with an injected monotonic clock. DataScope derives feature requirements from actual attribute sources and operators, validates supported features against the current generated catalog, requires `resource_attribute_types` and field mappings to equal the exact `RESOURCE_ATTRIBUTE` names referenced by the expression, and compiles a deterministic internal plan only when the target and operations are also valid. `data_scope_validate` and `data_scope_digest` return the embedded `value.scope_digest`, not a second hash over the full object.

The oracle reports no side effects. It has no executor, repository handle, network client, policy writer, permit issuer, or audit writer.

## Commands

From the repository root:

```bash
PYTHONPATH=conformance uv run --project conformance --frozen pytest conformance/tests/test_policy_semantic_oracle.py
PYTHONPATH=conformance uv run --project conformance --frozen python -m policy.semantic_oracle.runner
```

## Boundaries

This is not production Policy implementation and does not cover RBAC synthesis, fragments or bundles, Decision evaluation, policy heads and conflicts, persistence, authentication, tenant resolution, SQL generation, data-store execution, HTTP transport, real services, L2/L3 interoperability, or production admission.
