# LocalPep language-neutral conformance kit (FS-03)

This directory holds the FS-03 cross-language LocalPep vector suite consumed by
the Python SDK, the TypeScript `@foundation/sdk-core` evaluator and the Node
SDK. Every file is **test_only** material built from fixed test seeds; none of
it is production evidence.

## Files

| Path | Purpose |
| --- | --- |
| `vectors/decisions.json` | 58 complete, self-contained language-neutral LocalPep evaluator inputs with expected decision projections or stable `ContractError` codes (`source_id: conformance.local_pep.decisions.v1`). |
| `vectors/snapshots.json` | 33 language-neutral snapshot acceptance/refresh/restart/LocalPep scenario recipes (`source_id: conformance.local_pep.snapshots.v1`). Each language's deterministic test-only fixture builder materializes the derived signed snapshot material from the same fixed seeds and asserts the recorded outcome/error code. |
| `generate_vectors.py` | Deterministic generator for both files. `--check` verifies the committed files are byte-identical to a fresh generation. |
| `runner.py` | Cross-language runner: evaluates every `decisions.json` vector with the Python SDK evaluator and the built sdk-core evaluator through `node_consumer.mjs`, requires byte-identical canonical decision projections (or identical error codes), and prints a deterministic JSON report. |
| `node_consumer.mjs` | Node consumer executed by `runner.py` against `sdks/typescript/dist/index.js`. |
| `../run-local-pep.sh` | Builds `sdks/typescript` and runs `runner.py`. |

## Commands

```bash
# Regenerate (or --check) the committed vectors
python3 conformance/local_pep/generate_vectors.py --check

# Build sdk-core and run the cross-language LocalPep suite
bash conformance/run-local-pep.sh

# Conformance pytest wrapper (vectors, runner report, UNCOVERED markers)
uv run --project conformance --frozen pytest conformance/tests/test_local_pep_vectors.py
```

The runner exits `0` only when every vector agrees across Python and sdk-core and
matches the recorded expectation. It performs no writes and no network calls.

## Coverage (FS-03 exit conditions)

- T1 freshness: 300 s / 60 s category caps, descriptor and bundle
  `max_stale_ms` minimums, `effective_now == valid_until` equality for every
  material window, scope `not_after` equality and the 5000 ms future
  `issued_at` skew.
- T6 cross-tenant: GLOBAL/TENANT DENY precedence over CALLER ALLOW, cross-tenant
  rule source scopes and dependencies rejected as `integrity_error`.
- T7 DENY precedence, default DENY, baseline DataScope AND-root narrowing and
  widening `forbidden`, field projection subset/intersection, `module_ids`.
- T8 `ORG_UNIT_ID` selector with `OrgUnitRecord.state=ACTIVE` and window,
  disabled/expired/cross-tenant/missing OrgUnit and membership failure.
- T9 signed `effective_category`: FRESH_SENSITIVE and CRITICAL_APPROVAL fail
  closed (`fresh_facts_required` / `approval_facts_required`) regardless of
  rule condition outcomes.
- T10 AST negatives: unsorted `AND`, duplicate `OR`, `ALL`, unknown operators,
  unknown features, instruction budget and missing attribute evaluation errors.
- T13 language-neutral parity: Python, sdk-core and Node read the same
  `decisions.json` and must produce identical projections or error codes.
- T14 fail-closed fresh facts and no IdentityFacts / RegistrationFacts
  requirement for plain snapshot acceptance and local actions.
- T18 current RegistrationSnapshot MANIFEST/WORKLOAD state and MICROFRONTEND
  view isolation.
- Snapshot recipes cover T3/T4/T5/T11/T12/T15/T16/T17 acceptance and refresh:
  bootstrap response binding, six-field pin and root rotation, closed
  `AttestationRequest` freshness, 1001+ revocation cold-start tombstone,
  warm-start gap, anti-rollback checkpoint, compiler provenance and
  effective-action cross checks.
- I-01 multi-resource-type bundles: a PolicyBundle whose rules span two
  resource types is accepted with the bundle-wide
  `resource_attribute_type_map` derived from the signed ResourceDescriptors
  (same-name type conflicts fail closed with `integrity_error`), both
  resource-type actions evaluate through `LocalPep`, and an action-only type
  map cannot normalize the bundle.
- I-02/T19 stale-scope recipes: a context sealed before a resource-type
  rebinding (`snapshot.local-pep.reject.stale-scope-resource-type`) or a
  category escalation (`snapshot.local-pep.reject.stale-scope-category-escalation`)
  is rejected with a `ContractError` (`invalid_request`) against the current
  `EffectiveActionDescriptor`/`ResourceDescriptor` in both languages.
- I-03/T17 acceptance type-binding: type-invalid rule expressions
  (`snapshot.bootstrap.reject.type-mismatch`) are rejected at acceptance with
  `invalid_request` in both languages.
- I-04 empty genesis revocation: an empty `RevocationPage` genesis snapshot
  (`entries=[]`, wire §6.5) is accepted, refreshes (`PUBLISHED`) and restarts
  from the persisted envelope without an integrity error.
- Recipe kinds: `bootstrap_accept`, `bootstrap_reject`,
  `bootstrap_reject_persisted`, `refresh_accept`, `refresh_reject`,
  `restart_accept`, `local_pep_accept`, `local_pep_reject`.

## Boundaries (UNCOVERED)

- `REAL_FOUNDATION_ONLINE_ATTESTATION`: real Foundation bootstrap/attestation
  signing and `PolicySnapshotSource` HTTP adapters are FP-02/FS-06/FS-10 work.
- `REAL_PLATFORM_INTEROP`: no Keycloak, Postgres or live platform is used.
- `PRODUCTION_KMS`: all signing keys are ephemeral test-only Ed25519 seeds.
- `FULL_PROVENANCE_CONTEXT`: complete `PolicyBundleValidationContext` proofs
  require extra context not present in `SnapshotContent` (D-FS03-04).
- `FRESH_FACTS`: `FreshFactsBundle` / `FenceAttestation` / Grant / Permit
  runtime belongs to FS-04 and FS-04B; FS-03 fails closed.
- `BootstrapResponse.policy_attestation` is verified structurally and by
  signature/head/content binding only (D-FS03-05); readiness requires an
  explicit `AttestationRequest` round trip.
