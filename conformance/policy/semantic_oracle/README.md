# S05 semantic oracle

This directory is an executable, test-only reference model. It is deliberately independent of Contract, Python SDK, and TypeScript SDK implementations. No production package includes these files or their fixtures.

## Fixture model

`case.schema.json` closes each case to a `result_kind` discriminant and one of two expected projections:

- accepted: actual canonical JCS bytes, the result-bound digest (including the embedded DataScope digest where applicable), null error, and zero declared effects;
- rejected: null canonical bytes, null digest, one closed error code, and zero declared effects.

Every case also binds the exact input bytes as base64 to their SHA-256, one matrix reference, source references, a runtime coverage category, and a zero-side-effects assertion. Operation payloads, case/matrix documents, and the feature catalog share a strict decoder that rejects duplicate object members before typed construction or any digest work. The closed result discriminants are bound one-to-one with the current PolicyScope, PolicyExpr, DataScope value, DataScope digest, and DataScope plan operations. Future relation, RBAC, bundle, and decision work must add new operations and closed output/evidence variants atomically. `matrix.json` records per-family coverage and exact case membership. It also anchors the case document and schema by SHA-256. `runner.py` freezes the matrix anchor so fixture edits require an explicit, reviewable source change.

## Semantic baseline

PolicyScope accepts only internally consistent GLOBAL, TENANT, and CALLER combinations. PolicyExpr uses a closed AST and deterministic structural and runtime budgets. STRING_SET values are canonicalized by the complete JCS bytes of each element. AND and OR require already canonical, unique operand order and reject automatic repair. Runtime evaluation enforces 4096 PolicyExpr instructions or 2048 DataScope instructions and a 10 ms deadline; the deadline is tested with an injected monotonic clock. Before recursion or UTF-8 work, the oracle applies an iterative depth preflight, validates Unicode scalar strings, type-checks every feature-array member before uniqueness, and bounds revision text to 20 canonical digits before integer conversion. DataScope derives feature requirements from actual attribute sources and operators, validates supported features against the current generated catalog, and applies one exact `RESOURCE_ATTRIBUTE` mapping rule to validate, digest, and compile. `data_scope_validate` and `data_scope_digest` return the embedded `value.scope_digest`, not a second hash over the full object, and committed fixtures reject structurally valid input whose embedded digest was changed. Compile additionally requires `field_mapping.fields` to equal the same referenced-name set and supplied types.

The oracle reports no side effects. It has no executor, repository handle, network client, policy writer, permit issuer, or audit writer.

## Commands

From the repository root:

```bash
PYTHONPATH=conformance uv run --project conformance --frozen pytest conformance/tests/test_policy_semantic_oracle.py
PYTHONPATH=conformance uv run --project conformance --frozen python -m policy.semantic_oracle.runner
```

## Boundaries

This is not production Policy implementation and does not cover RBAC synthesis, fragments or bundles, Decision evaluation, policy heads and conflicts, persistence, authentication, tenant resolution, SQL generation, data-store execution, HTTP transport, real services, L2/L3 interoperability, or production admission.
