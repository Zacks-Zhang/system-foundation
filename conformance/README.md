# Foundation catalog-driven conformance

从仓库根目录执行：

```bash
uv sync --project conformance --frozen
uv run --project conformance --frozen pytest conformance/tests
bash conformance/run-policy-oracle.sh --stage S05-03
bash conformance/run-policy-oracle.sh --stage S05-02   # previous stage stays runnable with unchanged case results
PYTHONPATH=conformance uv run --project conformance --frozen python -m policy.semantic_oracle.runner
bash conformance/run-l0.sh
bash conformance/check-isolation.sh
```

## S05-03 executable semantic oracle

S05-03 keeps the six strict raw-JSON foundations, six ordered error-precedence cases and four budget plus-one requests, re-runs the 85 S05-02 stage-owned cases unchanged, and adds 73 stage-owned cases in `cases/rbac-provenance.json` (23 accepted / 50 rejected) for the four new operations `policy_source_digest`, `policy_composition_digest`, `policy_rbac_inputs_digest` and `policy_rbac_compile`, so the cumulative callable set is exactly ten operations. `rbac-provenance.json` carries the generated-vector goldens (source/composition/inputs digest and compile fragment bytes), the relation and finding cases (source provenance, composition graph, RBAC history), scope/revision/union/duplicate/time-window rejections, inactive-history acceptance, the four operations' request-bytes and deadline limit+1 cases, and the double-defect priority cases (schema+budget, scope+stale, digest+stale). The 85 S05-02 cases stay in `datascope-validate.json` (8) and `ast-datascope.json` (77). The checked-in `policy/oracle/fixture-index.json` grows from 357 to 430 fixtures: the 357 existing entries keep their exact bytes (the old-envelope S05-03 fixtures remain historical provenance) and the 73 new public requests are appended as `<case_id>.public` fixtures; `fixture-index.schema.json` pins `minItems=maxItems=430`. The checked-in `policy/oracle/fixture-index.json` binds the exact top-level public request bytes sent to Contract, Python and TypeScript package roots. Accepted requests pass the generated request schema; every public result is validated directly against the corresponding generated result schema. Rejected results contain the five exact `suppressed_effects`, empty matched rule IDs and empty actual side effects.

Every public result must validate directly against the generated `PolicyOperationResult` schema, and the runner compares the result `operation` with the case identity instead of rewriting it. When a rejected raw request has no reliably determinable top-level `operation` identity (invalid UTF-8, leading BOM, raw NUL, NaN/Infinity before the operation member, a non-string operation, or a truncated document before any operation member), or when the identity is outside the catalog inventory, all three runtimes return the `unknown` result sentinel: `accepted=false`, `error_code=invalid_request`, null canonical/digest/proof/decision, empty `matched_rule_ids`, the five suppressed effects and zero side effects. The sentinel is a result-side marker, never a routable operation, and the bounded prefix scan that derives it only produces error metadata.

The effect oracle wraps each dispatcher in an OS-observable trap window. The Python audit hook classifies `open` with write flags, `os.mkdir`/`rmdir`/`remove`/`rename`/`replace`/`link`/`symlink`/`truncate`/`chmod` and `shutil.copyfile`/`move`/`rmtree` as `business_write`, and `socket.*`, `urllib.*`, `subprocess.Popen`, `os.system`, `os.posix_spawn`/`posix_spawnp`/`spawn`/`exec`/`fork` and `pty.spawn` as `external_send`. The TypeScript worker patches fd-based `fs.openSync`/`open`/`promises.open` with write-intent flags, `writeSync`/`write`/`writev*`/`ftruncate*`/`truncate*`/`createWriteStream`, the existing path-based write APIs, `child_process` spawn/exec, `net.Socket.prototype.connect`, `dgram.createSocket` and `dgram.Socket.prototype.send/bind`, and `fetch`. Every observed run also executes real bypass actions inside the trap window (`os.mkdir`, `os.posix_spawn`, `os.remove`, `os.open`+`os.write` on Python; `fs.openSync`+`writeSync`, UDP `dgram` send and `fs.mkdirSync` on TypeScript) and fails unless each one is observed with its expected effect and would make an `expected.side_effects=[]` comparison fail.

These traps are runtime observation, not OS-level isolation. Known bypass categories are deliberately documented instead of being chased with more patches: Python `ctypes`/libc direct calls (`ctypes.CDLL(None).open/write`, `libc.system`) and `os.utime`/`os.chown` metadata changes are not audited; TypeScript `process.binding('fs')`, callback-form `fs.mkdir`/`rename`/`chmod`/`utimes`/`chown` and `worker_threads.Worker` side effects run outside the patched surface. The production policy modules do not use any of these APIs today, which is enforced statically: `conformance/tests/test_policy_import_guard.py` parses the three public policy entries (`contract/src/foundation_contract/policy.py`, `sdks/python/src/foundation_sdk/policy.py`, `sdks/typescript/src/policy.ts`) and their project-internal import closure with a Python `ast` walk and a TypeScript lexer/grammar, rejecting imports of `os`/`subprocess`/`socket`/`ctypes`/`shutil`/`pathlib`/`tempfile`/`multiprocessing`/`threading`/`signal`/`resource` and `fs`/`fs/promises`/`child_process`/`cluster`/`worker_threads`/`process`/`net`/`dgram`/`http`/`https`/`dns`/`tls` (with or without the `node:` prefix) and requiring every other external import to be explicitly allowed; fixture mutations prove the guard rejects direct and transitive forbidden imports while ignoring import text inside comments, strings, templates and regex literals. The guard only sees static import/export/require/`import()` specifiers: it does not follow the implicit execution of a package `__init__.py`, and it cannot see dynamic loading with computed module names or `process.binding`. OS-level isolation of those remaining paths is tracked by OP420 (CONF-ISO, parent OP306); the oracle report records this boundary in `effect_oracle_guard` (`coverage_note`, `known_bypass_categories`, `static_import_guard`).

The runner derives the callable set from catalog `policy_operation_registry.stage_allowlists[stage]` (S05-03: ten operations, derived from the inventory's `implemented_in_stage`), requires the manifest `callable_allowlist` to equal it exactly, rejects any mismatch in the stage-owned case files or runnable cases (`--stage S05-02` keeps running only the two S05-02 files with unchanged results), and sends every one of the 8 future operations through all three public dispatchers expecting `invalid_request` without counting them as implemented. Public requests use raw UTF-8 bytes only; duplicate members, invalid UTF-8/Unicode, a leading UTF-8 BOM, non-finite values and any number whose parsed IEEE-754 value lies outside `[-9007199254740991, 9007199254740991]` fail before schema, identically in Contract, Python and TypeScript. PolicyExpr and DataScope enforce bounded nodes, depth, fanout, attribute references, serialized bytes, 4,096/2,048 instructions and 10-ms local deadlines; public black-box cases keep only the limit+1 reject cases (4,097/2,049 instructions), which are stable on any hardware, while exact-limit acceptance is covered by the three dispatcher test suites with an injected clock because the contract only guarantees that an exceeded budget is `invalid_request`; the public wrapper additionally enforces a real 50-ms aggregate monotonic deadline across parse, schema, semantic and final-return checks. `AND`/`OR` require caller-sorted uniqueness while `STRING_SET` is canonicalized by complete-element JCS bytes.

The runner reads each actual `suppressed_effects` directly and never substitutes a safety projection. Python audit hooks and TypeScript filesystem/process/network traps record observable side effects while each public operation executes; any trap hit appears in the case's `side_effects` and fails the zero-effect expectation. A built-in meta-check separately proves that an injected non-empty accepted `suppressed_effects` or side-effect observation cannot compare equal to the expected empty arrays.

The fixture payload and schema digests remain bound to both design and product copies. `normalize_candidate.py --check` (S05-02 default) and `normalize_candidate.py --stage S05-03 --check` prove both sides byte-for-byte without runtime reads from `.local-run`. The request, node, work and deadline budget fixtures independently exceed only their own limit. S05-03 budget fixtures live in `rbac-provenance.json` as raw-byte cases whose `oracle_controls` are budget measurements the runner recomputes from the raw bytes (request bytes, JSON nodes, expression nodes, rule/effective-action/relation-edge counts and the registry work formula); a deadline limit+1 fixture injects `injected_monotonic_elapsed_ms=51` through the module-private clock of each runtime (`policy._TEST_CLOCK` in Contract/Python, `performance.now` in TypeScript) and never enters the public request. Missing fixtures, hand-written measurements, path escape, rehashed drift, formula drift or an extra exceeded dimension fail closed.

### S05 RBAC array-order contract

The test-only design entry for RBAC array order is `docs/design/foundation/s05-rbac-array-order-design.md`. Its machine-readable source is `conformance/policy/semantic_oracle/array-order.json`, validated by `array-order.schema.json`. The closed inventory covers 26 array paths across RBAC compile inputs, role permissions, PolicyExpr/DataScope, PolicyRule, PolicyFragment, PolicyBundle, EffectiveActionDescriptor, and both RBAC digest input forms. Ten paths are `ORDERED_PRESERVE`; sixteen are `UNORDERED_SORT`.

The authoritative default is that an array preserves order unless the Wire Contract explicitly marks it unordered. In particular, `RoleDefinition.permissions`, `RolePermission.actions`, `RolePermission.resource_types`, and the corresponding PolicyRule member arrays must not be sorted. Only explicit unordered containers are sorted by complete-element RFC 8785 bytes before digesting; nested ordered members remain untouched. Nine digest projection roots close transitive source, RBAC-input, PolicyRbacInputs, fragment, bundle, DataScope, field-projection, effective-action and composition sensitivity without accepting invented domains. PolicyComposition derives its affected arrays from both the fragment closure carried by each dependency's fragment digest and the single-scope RBAC-input closure carried by its `rbac_input_digest`.

Duplicate canonical actions have a general cross-field contract: values-only duplicate actions require `unique_by=null`, while identity duplicate actions require a non-empty `unique_by`; both require `unique=true`. This closes the `PolicyBundle.policy_dependencies` scope identity case without path-specific branching in the normalizer.

A reviewed reference inventory is frozen in the focused test, independently of the manifest consumed by implementation. The test compares every path's owner, exact JSON path, classification, action/sort pair, constraints, selector, guard, digest projection, output rule and source reference, then parses the design matrices to verify the same values. The complete 13-owner `coverage_boundary` is an unordered semantic set in that reviewed inventory; missing, duplicate, unknown or additional owners fail while harmless order changes are normalized by the inventory anchor. Unknown or duplicate paths, missing entries, selector ambiguity, pair or guard drift, broad source ranges, quote/hash drift, projection membership changes and source/format anchor drift also fail closed.

Run the focused contract and its schema:

```bash
uv run --project conformance --frozen pytest conformance/tests/test_rbac_array_order_contract.py
```

The test-only reference compiler in `policy/semantic_oracle/rbac.py` loads and validates the merged manifest and schema on every execution. Its path selection, classification, sort key, length bounds, duplicate action and `unique_by` identity all come from that contract. A runtime integrity pass also checks the coverage counters, inventory anchor, action/sort pair, projection membership, inverse digest-domain closure and Wire source hash before compiling. Missing or unknown projections, domains, paths and selector pairs therefore fail closed instead of falling back to a parallel field list.

The compiler recursively normalizes 26 manifest paths, including RBAC compile containers, role and permission arrays, PolicyExpr/STRING_SET, DataScope features, PolicyRule, PolicyFragment, PolicyBundle, EffectiveActionDescriptor and both RBAC digest input forms. Ordered permission, action and resource-type arrays remain byte-order significant; unordered containers use their declared action. It validates state, time intervals, same-scope references, exact role revisions, missing roles, duplicate identities, closed object fields, DataScope digest drift, structure budgets and the 4096-rule limit. A valid compilation emits source digests, the complete-input digest and the PolicyFragment digest without changing or consuming its input.

The public raw PolicyFragment, PolicyBundle, PolicyRbacInput(s), PolicyRule, PolicyDependency and EffectiveActionDescriptor boundaries are closed objects. Each entry runs the iterative structure budget before `deepcopy` or recursive normalization, rejects missing, unknown or wrong-typed members, and recursively normalizes nested PolicyExpr, STRING_SET, DataScope, field projection, role/permission and approval projection values. PolicyDependency requires all four source fields and preserves `GLOBAL -> TENANT -> CALLER`; EffectiveActionDescriptor verifies category/approval consistency and its descriptor digest; PolicyBundle verifies dependency scope, composition digest and content digest. Depth or container budget failures return `invalid_request` without leaking `RecursionError` or `KeyError`.

Every root array is type-checked as a JSON array before iteration, so `null` and numeric field values return `invalid_request`. PolicyRule enforces `ROLE_BINDING => ALLOW`, complete role source references and matching binding revisions; `DIRECT` requires `source_revision == rule_revision` and forbids role source references. PolicyBundle requires every rule interval inside the bundle window, one matching descriptor for every executable rule action, descriptor resource-type compatibility, and an independently recomputed `manifest_set_digest` over all effective and rule-referenced actions before content-digest acceptance.

Manifest-set members are deduplicated and sorted by the Wire tuple `(manifest_digest, action)` before applying `omni.foundation.manifest-set.v1`; canonical-object ordering is not accepted as an equivalent. The approval graph is closed before any bundle digest check: every `APPROVAL_REQUIRED` rule action must map to a same-template `CRITICAL_APPROVAL` descriptor, and each critical descriptor's request action needs a same-resource `FRESH_SENSITIVE` descriptor plus an independent ALLOW rule. Missing promotion, missing request closure, recursive approval, resource mismatch or conflicting templates reject the whole bundle.

Approval-request rule independence uses the complete Wire identity `(source_scope.scope_key, rule_id)`. The same `rule_id` in different source scopes is therefore two distinct rules when both scopes are legal dependencies; one rule carrying both target and request actions remains non-independent and is rejected.

These capabilities are test-only. Production RBAC compilation, dispatcher/Decision integration, PolicyBundle publication, persistence, real services, L2/L3, and production admission remain **UNCOVERED**. Consumers must use the merged manifest rather than duplicate hand-maintained field lists.

`policy/semantic_oracle/` is a test-only reference layer for the first S05 PolicyScope, PolicyExpr, and DataScope baseline. It uses its own closed loader and validation state machine, imports only the Python standard library plus the generic RFC 8785 implementation, and does not import `foundation_contract`, `foundation_sdk`, TypeScript SDK code, or a production Policy adapter. The directory is outside every Python and npm package root and is absent from the allowlists and package targets that build wheel, sdist, and npm tarball artifacts.

The current matrix contains 62 byte-exact cases: 19 accepted and 43 rejected. Each of the four semantic families has an accepted control, a single-field mutation, an object-relation mutation, a budget boundary, and a permutation/property case. PolicyScope covers GLOBAL/TENANT/CALLER key closure and invalid cross-scope field combinations. PolicyExpr covers bounded AST typing, strict JCS ordering and uniqueness for AND/OR, complete-element JCS ordering for STRING_SET, the Wire `^[a-z][a-z0-9_]{0,63}$` attribute name grammar, safe-number boundaries, and fanout-plus-one rejection. DataScope covers `data_scope_validate` and the dedicated `data_scope_digest` operation, committed embedded-digest-tamper rejection, current-catalog feature validation, source/operator feature derivation, shared exact referenced-attribute closure across validate/digest/compile, unavailable/unknown-feature rejection, compile-plan digests, and operation ordering. RBAC compilation covers ordered-member preservation, unordered permutation invariance, inactive filtering, exact source/input/fragment provenance, duplicate role and permission identities, missing roles, cross-scope bindings, revision drift, closed-field rejection, DataScope digest drift and fanout rejection. Malformed fixtures also cover duplicate object members, unpaired Unicode surrogates, non-string feature entries, complete-container depth 8/9, 500-layer literal containers, over-bound revision text, non-standard constants, and invalid numeric lexemes.

Feature validation reads `contract/generated/catalog.json` on each run instead of carrying a private allowlist. The authoritative catalog carries three features: `approval-grant-v1`, `resource-attributes-v1` and `resource-instance-digest-v1`; `resource-attributes-v1` entered the generated catalog in rework2, so DataScope controls that reference `RESOURCE_ATTRIBUTE` are accepted on their declared feature and the SDKs keep no private feature allowlist. The source-to-feature table is a derivation from the expression (RESOURCE_ATTRIBUTE, RESOURCE_INSTANCE) whose result is validated against the loaded catalog, and unknown required or available feature names are rejected before any type-map, mapping or digest relation work. Every operator is still traversed through the explicit DataScope feature derivation and the resulting source/operator trace is validated against the loaded catalog.

Accepted fixtures store the exact input bytes as base64 and a SHA-256 of those bytes. PolicyExpr and DataScope-plan results use domain-separated fingerprints; PolicyScope uses a test-only validation fingerprint. `data_scope_validate` and `data_scope_digest` both return the embedded `value.scope_digest`, whose preimage is the normalized DataScope body without that field; neither operation hashes the full Digest-bearing object a second time. `rbac_compile` returns the canonical `{fragment,rbac_input_digest}` projection and uses the PolicyFragment digest as its result digest; every rule carries a source digest and a stable `rule_id`. Tests independently reverse ordered members to prove source/input/fragment sensitivity and reverse unordered containers to prove invariance. The runtime reference evaluator also enforces the PolicyExpr 4096-instruction / DataScope 2048-instruction ceilings and the shared 10 ms deadline. Tests use an injected monotonic clock to exercise the time boundary deterministically. Rejected fixtures emit `null` canonical bytes and digest with an empty effect list. They are never projected from a successful value and then rolled back.

All raw JSON paths that affect semantic execution use one strict decoder: operation payload bytes, `cases.json`, `matrix.json`, and the authoritative feature catalog. Duplicate object members are rejected before last-wins construction. Integers are limited to the Wire safe range `[-9007199254740991, 9007199254740991]`; integer tokens are limited to 17 characters and floating-point tokens to 128 characters. NaN/Infinity, non-finite values, underflow, overflow, and parser recursion are closed as malformed input. DataScope expression preflight walks every dict/list without recursion, uses root depth 0, rejects depth above 8, and caps the complete raw container count at 512 before deepcopy or semantic recursion. `matrix.json` binds the exact `case.schema.json` and `cases.json` SHA-256 values, while `runner.py` freezes the matrix digest in source. Cases carry a closed `result_kind` discriminator bound one-to-one with the current operations. Editing fixture bytes, an input hash, a golden, an acceptance/error classification, a result discriminator, an effect assertion, or a referenced case therefore fails either matrix validation or independent semantic evaluation. The focused test also blocks every production import in the oracle's static import graph and runs the complete fixture suite under a runtime import guard.

The focused command is:

```bash
uv run --project conformance --frozen pytest conformance/tests/test_policy_semantic_oracle.py
```

This oracle is not a Policy service or production dispatcher. The delivered RBAC path covers test-only single-scope compilation and PolicyFragment provenance. Multi-scope runtime, PolicyHead/Decision/LocalPEP, production PolicyBundle publication, persistence, real IdP/DB, HTTP/service behavior, L2/L3 interoperability, and production admission remain **UNCOVERED**. Later S05 PRs must add their own fixtures and update the frozen matrix anchor rather than treating this baseline as evidence for those paths.

`run-l0.sh` 在启动任何 TypeScript probe 前进入 `sdks/typescript`，执行锁定安装和构建：`npm ci --ignore-scripts --no-audit --no-fund`、`npm run build`。随后 Python/TypeScript 对 catalog 中的每一种向量逐条执行，并比较 source expected、Python 和 TypeScript 三方结果。

`check-isolation.sh` 默认把当前 Python/TypeScript 源码复制到 OS 临时目录，构建 wheel、sdist 和 npm tarball，再从三个安装制品分别导入公共 API。也可以显式提供三种已有制品；三者必须同时设置：

```bash
export FC04A_PYTHON_WHEEL=/path/foundation_sdk-0.1.0-py3-none-any.whl
export FC04A_PYTHON_SDIST=/path/foundation_sdk-0.1.0.tar.gz
export FC04A_TS_TARBALL=/path/foundation-sdk-core-0.1.0.tgz
```

## Catalog、schema 与路由

当前 catalog 为 Contract 1.0、reader minor 0、catalog digest `sha256:607e780cfc9771128d49034d2e01a00d09c9d34d91ffa1b31157ad993d08d329`、catalog 文件 SHA-256 `sha256:f9df37e6011fce08125f8e17a0aac0fb52144817fea9d45e974bfa86f60ee9c9`、Wire SHA-256 `sha256:3b660c7a151e4eb5452422e019c559499b62d4ecbe6a9213be192a852fee3892`、OpenAPI SHA-256 `sha256:4567380c41d72be61f63609523d8dc2283591743651a97ca5d507500afa00208`。Catalog 包含 67 个 JSON Schema、10 个向量文件和 1 个 OpenAPI，共 78 个制品；67 个 schema 均有唯一 title，其中 63 个是顶层 object。

Runner 会独立校验：

- Wire source 的实际 SHA-256 与 catalog `source.sha256` 一致。
- catalog artifact identities 经 RFC 8785 JCS 和 SHA-256 重算后等于声明的 catalog digest。
- 78 个制品的实际摘要、唯一 path/source ID、67 个 schema 的 catalog binding、OpenAPI `info` 与全部 component binding。
- OpenAPI 的 67 个 components 逐个通过 `Draft202012Validator.check_schema`；其中 57 个包含非空本地 `$defs`，所有 components 均不得保留 `$id`，全部根 `$ref` 必须可解析。
- 10 个向量文件 envelope 的 catalog/contract/vector version 与 `source_id`；九份运行向量的跨文件 ID 全局唯一，Policy inventory 单独验证 92 条和空 runner allowlist。

路由只按 catalog `source_id` 和 operation capability 选择，未知 source、operation 或错配组合立即失败：

| `source_id` | 适配器 |
| --- | --- |
| `vectors.problem.v1` | 专用 Problem 正负响应适配器 |
| `vectors.registration-facts.v1` | Python `examples/registration-facts` 公共探针；Node `dist/conformance.js` |
| `vectors.manifest.v1` | `examples/manifest` 公共入口，Python/Node 双探针 |
| `vectors.identity-context.v1` | `examples/identity-context` 公共入口，Python/Node 双探针 |
| `vectors.context-envelope.v1` | Python `examples/context-envelope` 公共入口；Node `dist/conformance.js` |
| 其余四个已知历史 source | `foundation_sdk.conformance_probe` / `dist/conformance.js` |

输出按 operation 闭合：普通 operation 为五字段；JWS 为七字段；`manifest_submission` 增加 `status`；`approval_request_derive` 增加 operation/payload 双 digest；`actor_context_validate`、`actor_assertion_verify` 和 `delegation_validate` 使用各自身份投影；`context_envelope_validate` 增加 `jti`、raw envelope digest、request binding digest、scope digest 和实际 `kid`；`replay_consume` 增加 `jti`；`async_context_validate` 与 `async_context_restore` 增加 record digest 和实际 `kid`；Problem 使用独立四字段响应投影。拒绝结果不得保留 canonical bytes、digest、派生 digest、scope、jti 或验签投影。

## 实际计数

当前 9 个文件共执行 395 条唯一向量，其中 98 accepted、297 rejected。

| 域 | 向量 | accepted | rejected |
| --- | ---: | ---: | ---: |
| 历史六文件回归 | 170 | 41 | 129 |
| T01 RegistrationFacts | 25 | 7 | 18 |
| S02 Manifest/Resource/Action/URN | 103 | 27 | 76 |
| S03 Principal/Execution/Assertion/Delegation | 64 | 14 | 50 |
| S04 ContextEnvelope/Scope/Invocation/RequestBinding/Replay-Nonce/Async | 58 | 16 | 42 |
| S05-01 Policy inventory-only | 92 | 32 | 60 |

S05-01 inventory 不计入上述 395 条运行向量。92 条 inventory 实际覆盖 16 个 unique historical operations；S05-02 另执行 85 条 runnable cases（26 accepted / 59 rejected）：5 条 DataScope validate Q1 cases 与 3 条 rework2 DataScope cases 位于 `datascope-validate.json`，77 条 rework2 identity/number/UNBOUND/budget cases 位于 `ast-datascope.json`。S05-03 的 `run-policy-oracle.sh --stage S05-03` 累计执行 158 条 runnable cases（85 + 73：49 accepted / 109 rejected），其 implemented、cumulative、callable allowlist 与 runnable operation 集都必须精确等于十项（manifest allowlist 必须等于 catalog `stage_allowlists["S05-03"]`）；另外 8 项只作为 future-rejection 探针，不得计入实现数。`--stage S05-02` 仍可运行且结果不变。

历史回归继续覆盖 JCS、兼容性、Problem、RegistrationFacts 和 Descriptor JWS。S02 保留 Manifest、effective category、审批提升、URN/namespace 和 submission 行为；S03 保留 UTC 毫秒、registered crit/base64、四种 RegistrationFacts 状态、identity trust 三元事实、逐 proof workload 绑定、Principal/Execution/ActorContext、ActorAssertion、ExternalSubject、FieldProjection 与 Delegation 的既有验证。`registration_revision` 首值、并发和恢复分配规则仍未选择。

S04 的 58 条覆盖：规范化 method/path/query/header/body 字节与 content-type 绑定；重复、敏感、认证 token alias 或 structural credential header name、重复 query、body/header 篡改、1026-byte contentType、缺失 content-type 和 canonicalization 错配拒绝；ResourceFacts、collection/instance、最小字段投影和 scope attenuation；ActionInvocation 只接受已验签 Envelope 产生的 `VerifiedAuthorizationScope` seal，拒绝裸 scope/self-reported write；封闭 ContextEnvelope、真实 Ed25519 验签、camelCase private-key alias、extension 内 structural credential key、NumericDate overflow、无身份复制/凭证/自摘要；LOCAL_READ 的 jti 消费、重复或错绑拒绝、store unavailable；nonce 与 jti owner 字段分离；`async_context_validate` 保持纯记录验签，`async_context_restore` 必须提供当前 Actor/non-null current actor，并拒绝 delegation/assertion 从 null 变为 non-null、session revision 漂移、delegation remaining depth 漂移、派生 `scope_digest`、凭证、过期 continuation 和错 owner/key。所有 context trust inputs 明确 `test_only=true` 且 `production_trust_bundle=UNCOVERED`；context golden marker 摘要为 `sha256:3a1bf58e82a2100f2df39f8dd2dd6f98501a39ff21ccf4296323929ff12674b9`。

报告写入 `conformance/reports/l0-report.json`，包含 catalog/source/artifact digest、schema inventory、OpenAPI 摘要、各域计数、context test profile、逐 operation 三向结果和 UNCOVERED。报告文件由 `report.schema.json` 校验。报告目录被忽略，不提交本机路径或临时结果。

## 制品隔离

`check-isolation.sh` 检查源码与三种归档中的生产依赖、文件名、公开导出、schema title、验签调用和内容边界。wheel、sdist、npm tarball 三个隔离消费者分别执行完整 S04 的 58 条 context 向量，每端必须得到 16 accepted / 42 rejected；同时保留历史、T01、S02 和 S03 向量回归及独立 test-only Descriptor JWS golden。三个消费者都使用隔离环境中的 `VerifiedAuthorizationScope`/`restoreAsyncContextRecord` 路径，不能从源码模块或 conformance 进程借用 seal。

归档不得含 conformance runner、测试向量、测试私钥、test-only trust root、远程取钥、contract generator、关闭验签开关或 fake Foundation 生产组件。Python wheel/sdist 必须含 `context_envelope.py` 及 context schema 文件；npm tarball 必须含 `dist/context-envelope.js`、对应 `.d.ts` 和生成模块中的 ContextEnvelope/AsyncContextRecord/RequestBinding 等 schema。Python 与 TypeScript context 模块必须保留真实 Ed25519 验签调用，绕过验签负例必须使隔离检查失败。隔离报告写入 `conformance/reports/isolation-report.json`。

## 覆盖边界

通过只说明当前记录制品上的公共 SDK L0 行为、`policy/semantic_oracle/` 中实际列出的 test-only 参考语义，以及 S05-03 累计十项 public operation（六项有界 AST/DataScope 与四项 RBAC source/provenance 摘要）的 158 条 stage-owned cases（85 + 73）。其余 8 个 Policy operation、真实 Policy service/store、业务 SQL/query executor、Policy/Trust/Fence/Approval 全量生产语义、HTTP 生产服务、真实传输、真实 IdP/TrustBundle、持久 Replay/Nonce、Postgres、Collector、完整 L2/L3、部署、安全与性能验证、供应链准入、生产准入和 GA 均未完成。本结果不得外推为 FC-ALL、FS-00、FP-00、Core/SDK GA 或 OP261 完成。
