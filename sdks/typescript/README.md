# @foundation/sdk-core

FC-03C 的 Node.js Foundation 契约消费包。线类型、closed schema 常量和契约元数据均由 `catalog.json` 及其全部 JSON Schema 动态生成；不维护第二套手写字段模型。当前 machine identity 为 `sha256:a36bd137eac6e9ec0f1c249a6e38bc86030c9099acacd730666c8dfd34fbc9e3`、generation profile digest 为 `sha256:eae6266e15837ab6234aaa6108087a73657cd670247e2174907f9f6ea98ae45d`、catalog file SHA-256 为 `f46f2483944267e63d5a074e6941e576f4aafdbbe19b61e30a5d73ed8b8411ff`，TypeScript generator 为 `0.6.0`，catalog/schema/vector 为 `0.10.0`，生成 109 个 schema/123 个 artifacts（含 S08 的 8 个对象与 80 条向量）。S05-05 在 package root 提供唯一 `executePolicyOperation(rawBytes)`，仍精确路由累计十八项 operation；`catalog.features` 保持五个既有名称，SDK 不维护私有 feature allowlist。S01–S08 公共语义与历史向量保持。

## 安装与配置

本包仍是 `private` 的 Contract 1.0 候选实现，未发布到 npm registry，也不是 SDK GA。仓库内开发使用 Node.js 22 或更高版本：

```sh
npm ci
npm run build
```

隔离消费时先构建并生成 tarball，再在业务侧安装：

```sh
npm pack --ignore-scripts
npm install /absolute/path/to/foundation-sdk-core-0.1.0.tgz
```

包不读取环境变量或全局配置。RegistrationFacts 的当前 action `manifest_digest`、已认证 `workload_id` 和 FenceAttestation 中的 `registration_facts_digest` 必须由调用方显式传入；生产签名事实、信任链和 Fence 获取仍由后续组件负责。

## 生成与检查

```sh
npm run generate
npm run generate:check
```

生成器默认读取仓库的 `contract/generated/catalog.json` 并写入 `src/_generated`。也可以显式指定输入和输出，用于独立复现比较：

```sh
node scripts/generate.mjs \
  --catalog ../../contract/generated/catalog.json \
  --out /tmp/foundation-sdk-generated
```

`--check` 比较完整期望文件集，手改、漏生成和额外文件都会失败，且检查过程不写文件。生成器从 catalog 枚举全部 JSON Schema，递归输出 root schema 与 `$defs` 类型，支持本地 `$ref`、`anyOf`/`oneOf`/`allOf`、nullable/type 数组、闭合对象和有界 map；未知类型构造直接失败，不生成 `any` 隐藏问题。生成物通过 `generatedCatalog` 与 `sourceDigests` 分别记录 structured `machineIdentity`、`generationProfile`、catalog 文件 SHA-256、generator version `0.6.0`，以及每份 schema 的 catalog 路径和原始字节 SHA-256。源 JSON Schema 的 `x-machine-identity` 与 `x-generation-profile` 必须分别与 catalog 一致；运行时 schema 常量剥离这两个非校验 annotation，避免旧 Ajv 消费者误读，身份仍由上述 public generated exports 保留。Python/TypeScript generator 都在生成输出前拒绝退休 `catalog_digest`、任意层级 `x-catalog-digest` annotation 与 `catalog.source.sha256` 形状，失败时不创建或写入 generated output；合法的 machine identity、generation profile 与逐文件 artifact `sha256` 仍是唯一权威。TypeScript generator 递归拒绝任意层级 `x-catalog-digest`，8 个 runtime 的 strict Ajv 只注册当前非校验 keyword，不再把旧 annotation 当作已知 keyword，并且 policy runtime 负控证明它会使 schema 编译失败；生成器不读取 Wire prose 或原始整文摘要。

## 构建与测试

```sh
npm ci
npm run typecheck
npm test
npm run build
node scripts/check-package.mjs
```

测试覆盖 13 个向量制品：其中十二份运行文件共 619 条（166 条接受、453 条拒绝；含 S08 的 80 条 26/54），另一份 92 条 Policy 文件按 inventory-only 单独校验。Policy oracle 累计计数与十八项 callable allowlist 保持；TypeScript 与 Contract/Python 对 S08 的 CloudEvent、Usage 与兼容边界逐结果一致。

S05-05 的四个 operation 在 TypeScript 端与 Contract、Python 逐结果一致，并共用同一 raw-byte dispatcher、聚合预算与错误优先级。`authorization_data_scope_validate` 的跨对象关系失败为 rank 6 `integrity_error`（不返回 `context_mismatch`），freshness 低于 effective category 或 `CRITICAL_APPROVAL` 缺少 `approval_required` 为 rank 11 `forbidden`；它与既有 ContextEnvelope 同类输入的错误码差异是新 operation 的 registry 语义，不是兼容层。`delegation_constraints_validate` 按 D1-A 比较四个参与表达式（`data_scope.expression`、`parent_data_scope.expression`、非 null `resource_constraints`、非 null `parent_resource_constraints`）的属性引用名并集：missing 为 rank 3–5 `invalid_request`，extra 为 rank 6 `integrity_error` 且先于 rank 7 与 rank 8；可选时间窗在 `effective_now` 落在窗口外或等于 `expires_at` 时为 rank 10 `snapshot_stale`。`policy_decision` 要求声明 feature 覆盖派生 feature（缺项 rank 8 `integrity_error`）、`rule.data_scope.policy_revision` 等于 `bundle.policy_revision`（否则 rank 9 `revision_conflict`）、多条命中 ALLOW 的 `field_projection` 取交集，并按 D3-B 在预算超限时停止继续求值但仍以已收集匹配完成 rank 11 判定（扩大为 `forbidden`，否则 rank 12 `RUNTIME_EVALUATION_ERROR` 的 `DENY`）；Wire §7.3 的边界是不产生部分 ALLOW、不为给出 allow 而截断表达式，rank 11 使用已收集匹配不属于「跳过规则以返回部分结果」。`policy_head_validate` 采用「同 revision 全等幂等，否则严格 +1」，回退或跳级为 rank 9 `revision_conflict`。D2-C work units 中 `policy_head_validate` 的 `rule_count`/`effective_action_count` 取 bundle 存在时的数组长度（否则 0），`relation_edge_count` 只计 `value`、`previous` 与 `checkpoint` 的 dependencies，不单独计入 `bundle.policy_dependencies`；authorization 与 delegation 的三项均为 0。
S05-06 不新增 operation、不改 Wire、不改生成物：TypeScript 端的 `CURRENT_STAGE` 推进到 `S05-06`，`executePolicyOperation` 仍从 catalog 的 `policy_operation_registry.stage_allowlists["S05-06"]` 精确派生同一组十八项 operation，路由集合、结果、错误优先级与错误码均不变。S05-06 拥有 0 条新 case，`run-policy-oracle.sh --stage S05-06` 原样重跑前序阶段累计 314 条 stage-owned case；发布制品侧由 `conformance/isolation.py` 的制品级 oracle 覆盖：隔离安装后的 npm tarball 与 Python wheel、Python sdist 执行同一批 296 条公开请求 case 并与 case 预期逐条比对，其余 18 条依赖 harness 注入控制的 case 仍只由源码级 oracle 覆盖并被显式登记。

```sh
node dist/conformance.js \
  --catalog ../../contract/generated/catalog.json \
  --vector ../../contract/generated/vectors/registration-facts.json
```

TypeScript 使用 NodeNext ESM 和 `tsc`，构建输出 `dist`，包含声明文件且不包含 source map。npm 生产 tarball 固定为 30 个文件，精确包含 `dist/snapshot.js`、`dist/snapshot.d.ts`、`dist/policy.js`、`dist/policy.d.ts`，以及既有 Manifest、identity 与 Context 模块；不包含 probe、test-only trust 适配器、test-only 运行时故障入口（`dist/test-only-policy-fault.js`）、生成器、测试、向量、fixture 或上游 contract 文件，也不暴露 conformance bin 或 export。`scripts/check-package.mjs` 使用真实 tarball 在空目录安装，保留 Descriptor/JWS 消费验证，从 package root 执行六项 allowlist、accepted DataScope 与 future operation rejection，并继续实际执行全部 103 条 Manifest、64 条身份与 58 条 Context 向量。

## Policy AST 与 DataScope

`executePolicyOperation(rawBytes)` 只接受 `Uint8Array` 原始 UTF-8 bytes。请求必须是 generated `PolicyOperationRequest` 的顶层闭合分支；duplicate member、非法 UTF-8/Unicode、非有限值和越界整数在 schema 前拒绝。数学值为整数且绝对值超过 `2^53-1` 时，即使写作 `.0` 或 `e0` 也在 schema 前拒绝。成功返回 JCS canonical bytes 与 schema 规定的 digest；`data_scope_validate` 的 `resource_attribute_type_map` 永远必填，key 集必须精确等于表达式引用的 `RESOURCE_ATTRIBUTE.name`，无资源属性时为空对象。`policy_bundle_self_validate` 在 descriptor digest 复算前将 `effective_actions` 的逐字节相同重复判为 `invalid_request`；同一 action identity 的不同 canonical body 继续为 `integrity_error`。接受结果 `suppressed_effects=[]`；拒绝结果 canonical/digest/proof/decision 全空、`matched_rule_ids=[]`、固定五项 suppressed effects，实际 `side_effects=[]`。源码树 Policy oracle 在只读、无网络、禁止进程派生的 OS sandbox 内执行 TypeScript dispatcher，不以进程内 trap 代替隔离；`executePolicyOperation` 本身不会为直接消费者创建 OS sandbox，嵌入方仍须按自身信任边界隔离进程。oracle 的字符串故障注入仍只经不进入发布包的仅测试模块 `src/test-only-policy-fault.ts` 按次传入；S05-05 起 `createPolicyOperationDispatcher`（位于 `src/policy.ts`，不从 `index.ts` 导出）另有一个 rank 11 求值之后的注入点，用于表达「扩大结果」的结构化 fault，package-root 不可访问断言与 S05-04 字符串 fault 回归不变。生产 `executePolicyOperation(rawBytes)` 不读取任何用于注入的全局变量或已安装状态；公开入口的签名不变，未注入故障时的行为也不变；设置旧的 oracle 故障注入全局不再产生任何效果，过去依赖该全局得到 `internal` 结果的环境现在会得到正常结果。

PolicyExpr 限制 256 nodes / depth 16 / fanout 64 / 64 属性引用 / 65,536 canonical bytes / 4,096 instructions / 10 ms；DataScope 限制 128 nodes / depth 8 / fanout 32 / 32 属性引用 / 32,768 canonical bytes / 2,048 instructions / 10 ms。`AND`/`OR` 的每个 operand 先做递归规范化（嵌套 `STRING_SET` 先按元素 JCS bytes 排序，嵌套表达式递归规范化），再按该规范化副本的完整 canonical bytes 排名；调用方声明的顺序必须已按该排名排序且唯一，外层 key 使用递归规范化副本，嵌套 `AND`/`OR` 的顺序与唯一性由后续递归 walk 校验，外层 `args` 本身不会被排序、去重或改写。`STRING_SET` 自动 canonical sort。全局 1,048,576 bytes、8,192 nodes、16,384 work units 和 50 ms monotonic deadline 覆盖 parse、generated schema、语义求值，并在成功返回前再次检查。validator 初始化热身只移除了首次 Ajv 分支编译成本，不改变 50 ms 语义 deadline。

`policy_expr_validate` 与 Hook 的 Expr 没有 type map；`RESOURCE_ATTRIBUTE.name` 按算子槽位绑定，例如 `NOT(unbound)`、Hook `EQ(unbound, STRING)` 合法，`IN(unbound, STRING)` 不合法。普通 PolicyExpr 的 `IN` 只接受 `STRING, STRING_SET`，`STRING_SET, STRING_SET` 仅限 DataScope 的显式集合语义；两侧都有确定类型时普通 mismatch 仍拒绝。DataScope validate/digest/compile 始终要求精确 type map，不使用未绑定推断。Hook 的 canonical subject 是规范化后的表达式；boolean `true` 的 canonical bytes 固定为 `true`。

DataScope `required_features` 和 compile `available_features` 先按 generated catalog feature namespace 与冻结的 DataScope source feature 词汇校验；未知名称返回 `invalid_request`，再比较 required/available 和表达式实际 source。成功的 feature 声明还必须与表达式语义精确一致。

```sh
npm run build
node examples/policy.mjs
```

## Principal / Execution / ActorAssertion / Delegation API

`identity-context.ts` 只消费 catalog 生成的闭合 schema，并复用 RFC 8785 canonical bytes、Ed25519 Compact JWS、`ContractError` 和纯函数边界：

- `principalContextMaterial` / `executionContextMaterial` / `externalSubjectMaterial` / `fieldProjectionMaterial` 返回规范字节和域分隔摘要；`principalContextDigest` 等短入口只返回摘要。
- `validateActorContext` 重算完整 principal 与 execution 两类摘要，并要求外层的两条摘要、嵌套事实和 principal 投影一致。
- `signActorAssertion` 只签名去除 `signatures` 的 assertion body；`verifyActorAssertion` 先按调用方实际 issuer 与 Compact JWS `kid` 取 key、验签和核对原始 canonical payload，再从实际结果生成唯一 assertion reference 和完整 ExecutionContext/ActorContext。
- `delegationBodyDigest` / `delegationChainDigest` 分别计算完整 grant body 与 root-to-leaf digest 链；`signDelegation` 生成单跳测试可验签结构；`validateDelegationChain` 校验无环连续链、audience、时间窗口、严格递减深度、当前状态引用、action/resource/field 子集和 signer principal。`DelegationProofTrustView` 必须同时返回 public key、canonical signer principal digest 和精确 signer workload ID；每条 child proof 的 workload 都必须等于父 grant 的 delegate workload。
- `CALLER_ONLY` 在 S03 仍合法用于 ActorContext 的 null assertion reference，但不作为 ActorAssertion 的主体；S03 自身不实现 Envelope，S04 已实现 ContextEnvelope，Fence 与生产 TrustBundle/IdP 仍为 UNCOVERED。

构建后可运行独立示例：

```sh
npm run build
node examples/identity-context.mjs
```

## Manifest / Resource / Action / URN API

`src/manifest.ts` 由 catalog 中同一套生成 schema 和 digest domain 驱动：

- `validateManifest` 校验闭合结构、签名线值、Manifest digest、资源/action/meter/API/Hook/view/event/extension/namespace 语义。
- `checkManifestSubmission` 区分 `ACCEPTED`、同 digest 的 `IDEMPOTENT` 重放，以及同 revision 不同 digest 的 `revision_conflict`。
- `validateManifestSet` 按 `publisher_id,module_id,manifest_revision,manifest_digest,action` 排序并去重，输入换序或重复不改变 digest。
- `validateEffectiveAction` 校验 declared/effective category、风险提升、模板/OA capability、独立审批申请 action 和完整 action descriptor digest。
- `deriveApprovalRequest` 生成 `ApprovalRequestOperation` 与完整 `ApprovalOperation` payload 的域分隔双摘要。
- `validateUrn`/`parseUrn` 与 `validateNamespaceOwnership` 按严格 ASCII bytes 和 segment 边界处理 resource、action、capability、meter 及 GLOBAL/TENANT namespace。
- `eventSchemaDigest` 对受限内联 JSON Schema 计算 `omni.foundation.event-schema.v1` 摘要。

本地可执行示例展示 Manifest、submission、ManifestSet、审批提升、双摘要、URN 和 namespace：

```sh
npm run build
node examples/manifest.mjs
```

同一示例也可作为只消费输入、不读取 `expected` 控制分支的公共探针，输出全部 Manifest 向量的闭结果：

```sh
node examples/manifest.mjs \
  --catalog ../../contract/generated/catalog.json \
  --vector ../../contract/generated/vectors/manifest.json
```

## RegistrationFacts API

`RegistrationFacts` 线对象只有闭合的 `manifest` 和 `workload`，不包含 `microfrontends`，也不自行添加 `schema`、`contract_version` 或默认字段。生成类型和 `registrationFactsSchema` 来自唯一 catalog 输入。未冻结的 Contract 1.0 初始全集直接包含 manifest 四态，`min_reader_minor=0` 保持不变，不新增 feature、minor 版本或兼容映射。

```js
import {
  registrationFactsDigest,
  validateRegistrationFacts,
} from "@foundation/sdk-core";

const facts = {
  manifest: {
    publisher_id: "pub_example",
    module_id: "mod_example",
    manifest_revision: "42",
    manifest_digest: `sha256:${"1".repeat(64)}`,
    state: "ACTIVE",
  },
  workload: {
    workload_id: "wl_example",
    state: "ACTIVE",
    revision: "7",
  },
};
const options = {
  expectedManifestDigest: facts.manifest.manifest_digest,
  expectedWorkloadId: facts.workload.workload_id,
  registrationFactsDigest: registrationFactsDigest(facts),
};
const readable = validateRegistrationFacts(facts, options);
const executable = validateRegistrationFacts(facts, {
  ...options,
  executable: true,
});
console.log({ readable, executable });
```

- `registrationFactsDigest(value)` 先校验闭合 schema，再按 `omni.foundation.registration-facts.v1 || 0x00 || RFC8785(value)` 计算 SHA-256；它不替代 action/workload 绑定校验。
- `validateRegistrationFacts(value, options)` 校验 schema、完整对象摘要和 `expectedManifestDigest`/`expectedWorkloadId` 绑定。manifest 的 `ACCEPTED`、`ACTIVE`、`DISABLED`、`REVOKED` 都是合法可解析线值；默认只读取，不授予执行权。workload 保持 `ACTIVE`、`DISABLED`、`REVOKED` 三态，`ACCEPTED` 不是合法 workload 线值。
- `executable: true` 额外要求 manifest 和 workload 都为 `ACTIVE`。manifest 的 `ACCEPTED`、`DISABLED`、`REVOKED` 与 workload 的非 ACTIVE 状态都抛出 `ContractError("forbidden", ...)`；不把 `DISABLED` 映射成 `REVOKED`，也不把它当成未知枚举。
- 未知或缺失 state、额外字段抛出 `invalid_request`；对象 digest 或两项绑定不匹配抛出 `integrity_error`。校验失败抛错，不返回部分 facts；conformance 的拒绝结果固定为 `canonical_hex=null`、`digest=null`，没有业务写、permit、成功审计或外部发送。

RegistrationFacts 完整可运行示例在构建后执行：

```sh
node examples/registration-facts.mjs
```

示例逐一读取四种 manifest 状态，并实际验证只有 `ACTIVE` 可执行。示例中的显式 revision 只演示线值语法，不规定 `registration_revision` 的首次分配、并发或恢复规则。

## Context Envelope / Scope / RequestBinding / Replay / Async API

`src/context-envelope.ts` 消费 catalog 生成的闭合类型，并对线上对象执行逐层绑定校验：

- `verifyContextEnvelope` 只接受 Ed25519 Compact JWS，先按实际 issuer、workload 和 kid 获取测试或调用方信任视图中的 key，再验签和核对 canonical payload。返回的 `VerifiedContext` 以 `WeakSet` 标记，不能被普通对象伪造；`ReplayGuard` 只接受该验证结果。
- `validateResourceFacts`、`validateAuthorizationScope` 与 `attenuateAuthorizationScope` 把 action/resource/instance/facts/field projection 绑定到机械计算的域分隔摘要。collection 与 instance 不可互换，实例摘要必须由独立事实提供，`field_projection_digest` 不能反过来扩大 scope。`attenuateAuthorizationScope` 按 Wire Contract §5.1.2 处理 DataScope：父 `data_scope` 为 null 时子级可为任意合法 DataScope；父非 null 时子级必须与父规范相等，或为规范排序且唯一的 `AND` 根、恰好包含一个与父表达式规范相等的成员且其余为合法谓词；`OR` 包裹、否定父级、改写/删除/扩大父级、未规范化排序或重复参数均以 `invalid_request` 拒绝。该比较复用 `policy.ts` 内部 `dataScopeAttenuates`/`expressionAttenuates`（不从包根导出、行为不变），`action`/`resource`/`operation_digest`/`request_payload_digest`/`resource_attribute_digest` 仍要求精确相等。
- `validateActionInvocation` 的第二个参数只能接收 `verifyContextEnvelope` 产生的 `verified.authorizationScope` provenance seal；裸 scope、普通 `{ digest }`、自报 scope 和自报 compare basis 都在进入比较前拒绝。调用还必须与实际 action、resource、operation、payload 和 ResourceFacts 一致，field projection 只能是签名范围的子集。
- `HttpBody.create` 只接受最多 16 MiB 的原始字节；规范化后的 `content-type` 最多 256 字符。raw bytes 保存在对象私有 storage 中，公共 API 只暴露 `byteLength`、`contentType` 和 `digest`，`toString`/inspect 也不显示 body。`buildRequestBinding`/`verifyRequestBinding` 绑定规范化 method、path、原样 query、semantic headers 和 body 摘要。重复或含糊 query、重复 `content-type`、敏感 header、路径或字节篡改均拒绝。
- `InMemoryReplayStore`、`InMemoryNonceStore` 和 `ReplayGuard` 是同步测试适配器。replay owner 是精确的 `(iss,aud,jti)`，nonce owner 是 `(purpose,nonce)`；`LOCAL_READ` 必定消费 jti，重复消费抛 `integrity_error`。该存储不提供生产持久化语义。
- `verifyAsyncContextRecord` 只验证所有 Async Compact JWS 覆盖完整 canonical record body，并核对 workload、actor、scope、时间、request binding 和 record digest；它不接受当前 actor，也不授予 worker 恢复资格。需要 worker 准入时调用 `restoreAsyncContextRecord`，它要求当前 ActorContext，并双向比较 presence；session、delegation 与 assertion reference 必须完整 canonical 相等，包含 `session_revision` 和 `remaining_depth`。记录中的 null 不能被恢复为新增非 null 事实，已存在的 session、delegation depth 或其他 continuation 字段也不能替换或降级。`signAsyncContextRecord` 对同一绑定重新签名。

可运行示例展示真实 Envelope 验签、原始 body/request binding、LOCAL_READ replay 拒绝、Async 恢复和重签：

```sh
npm run build
node examples/context-envelope.mjs
```

同一示例也可作为只按 `operation` 执行、不以 `expected` 选择控制流的公共探针：

```sh
node examples/context-envelope.mjs \
  --catalog ../../contract/generated/catalog.json \
  --vector ../../contract/generated/vectors/context-envelope.json
```

本片没有复制身份事实或以 `scope_digest` 代替 scope。credential/auth 字段按 kebab-case、snake_case 和 camelCase 归一后，按秘密与认证语义拒绝；`privateKey`、`token`、`raw_token`、`opaque_token`、`authorizationScope`、`x-auth-token`、`x-access-token`、`x-api-token`、`authorization-scope`、`token-id-digest` 等别名不能进入线对象、extension、semantic headers、JWS payload 或摘要输入。NumericDate 超出可解析的四位 UTC 年历时稳定抛 `ContractError("invalid_request")`。S05-05 覆盖累计十八项 Policy operation；真实 Policy service/store、SQL/query executor、TrustBundle/Fence、真实 HTTP 服务、共享 audience 的多 tenant 生产映射、真实 IdP、持久 ReplayStore/NonceStore、真实传输和生产准入仍为 UNCOVERED。原始 token、cookie、bearer/API key 和 JWT 不得进入 Context/Actor/Async 线对象。


## Trust / Identity / Registration / Snapshot API（S06）

`snapshot.ts` 与 Contract、Python SDK 共享同一冻结契约并从包根导出：`validateTrustBundle`、`validateBootstrapPin`、`verifyRootRotation`、`matchOrgUnit`、`validateIdentitySnapshot`、`validateRevocation`、`applyRevocationPage`、`registrationCoverageDigest`、`validateRegistrationSnapshot`、`snapshotContentDigest`、`validateSnapshotHead`、`validatePolicyAttestation`、`loadSnapshot` 与统一派发 `executeSnapshotOperation`（16 个 operation）。实现与 Python 逐项一致：闭合 schema（Ajv 2020-12）、domain-separated digest、`@noble/curves` Ed25519 验签、bootstrap pin 自包含校验与 pin→rotation 链、OrgUnit 选择器（ACTIVE + 同 tenant + 窗口内）、撤销游标连续/gap/幂等重放、RegistrationSnapshot 覆盖重算（含 REVOKED tombstone）、SnapshotHead↔SnapshotContent 绑定、PolicyAttestation 请求绑定与新鲜度、`loadSnapshot` 冷/暖启动语义。复核返修还要求外部 TrustBundle 与 SnapshotContent 中的 bundle 一致后才触发验签，绑定 attestation head、执行 S05 PolicyBundle 自校验与 Manifest descriptor digest 重算，并为 `validateRevocation` 增加 CONTENT Ed25519 验签以及 `effective_at <= recorded_at + 5000ms` 固定窗口；`effective_at > recorded_at + 5000ms` 统一返回 `integrity_error`。`applyRevocationPage` 跨最高位置仍比较对应 digest，热启动拒绝持久化游标回退。`RevocationPage.from_cursor` 是首条返回 entry 自身 cursor（inclusive start），genesis 页从 sequence 1 开始，首条 `previous_cursor` 按序列规则为 null 或前一条 cursor，空页 `next_cursor=from_cursor`；`matchOrgUnit` 使用 Wire 1.3 已登记的 `omni.foundation.org-unit-record.v1` 对匹配到的完整 `OrgUnitRecord` 计算摘要，不作为线对象自身 digest，也不得替换其他对象域。

`conformance.ts` 的 `VECTOR_OPERATIONS` 接入 16 个 S06 operation，最终输出与 `conformance/l0.py` 的 `_projection_fields` 逐字一致：8 个签名类 operation 输出 `verified_kid`，`revocation_page_apply` 输出 `next_cursor`，其余为五字段闭合投影。可执行示例：

```bash
node sdks/typescript/examples/snapshot.mjs
node sdks/typescript/dist/conformance.js --catalog contract/generated/catalog.json --vector contract/generated/vectors/snapshot.json
```

示例使用运行时生成的 test-only 临时密钥构造完整快照并验证 ready。真实 bootstrap、fresh 在线 attestation、生产 KMS、Fence（S07）、HTTP/Event/Audit/Usage（S08）与完整 L2/L3 仍为 **UNCOVERED**。

## Fence / Approval / Permit（S07）

`executeFenceApprovalOperation` 与 Contract、Python SDK 执行同一 14 项参考 operation 和 46 条语言中立向量。`conformance.ts` 仅在 test-only 探针中注入必需的 signer；生产模块不接受静默占位签名。实现覆盖 Application scope 派生、Case 幂等与自批拒绝、callback replay、Grant 唯一消费、Permit 逻辑幂等恢复、discover 只读、消费 CAS 与发送 owner/outcome 边界；签发、恢复和发送复核当前 fence、Grant 时间窗、Permit 有效期与撤销，`recordPermitOutcome` 要求显式 `ownerId`，仅同一 owner 可在幂等 provider 上做最多三次尝试，attempt 不写 `outcome_recorded_at`，且每次 attempt 都按 `effectiveNow` 重验当前 Permit、Grant、fence 与撤销状态；同 epoch 恢复和发送必须匹配原 `fence_state_digest`，仅允许契约明确的更高 epoch；终态后调用零副作用拒绝。真实 Fence primary、Flowable、KMS、provider exactly-once 与业务副作用仍为 UNCOVERED。

## Descriptor JWS 边界

`signWorkloadRegistrationDescriptor` 对六字段 preimage 的 RFC 8785 字节签名。`verifyWorkloadRegistrationDescriptor` 先校验全部 Compact protected header，再通过调用方提供的同步本地 `WorkloadRegistrationTrustView` 查 key 并验完所有签名，最后解析 canonical payload、核对原始 payload digest 和 full Descriptor 的每个字段。`typ` 只要求非空字符串，不另设固定值 allowlist。

`workload_key_thumbprint` 是被注册 workload 密钥的标识，不是 Foundation 注册签名的 `kid`。实现不会用前者查找签名 key，也不会选择 `registration_revision` 的首次值。

依赖要求的 Node 下限为 22。当前包不实现生产 TrustBundle、bootstrap、远程 key URL 或真实注册密钥管理；这些仍是 UNCOVERED。测试私钥和 test-only root 只存在于测试与检查脚本中，不进入生产 tarball。

## S08 HTTP/event helpers

src/http-events.ts exports HTTP_EVENT_OPERATIONS and executeHttpEventOperation for the generated S08 vectors, together with idempotency, cursor, event, audit and Usage helpers. Run npm run build --prefix sdks/typescript and node sdks/typescript/examples/http-events.mjs. These helpers do not start an HTTP server, collector or delivery worker.

## FS-02 signing-input helper and strict JSON export

The package root additionally exports two language-neutral, additive helpers used by the Node FS-02 SDK (`@foundation/sdk-node`); neither changes existing behavior, vectors or outputs, and neither introduces Node-specific APIs, keys, storage or HTTP into this package:

- `prepareContextEnvelopeSigning(value, { kid })` returns immutable signing material for a ContextEnvelope: `protectedSegment`, `payloadSegment`, `signingInput` (the exact `header.payload` ASCII bytes) and `finalize(64-byte signature)` which assembles the Compact JWS. It runs the same closed `ContextEnvelope` schema, credential scan and protected header construction as `signContextEnvelope` (EdDSA, `contract_version` 1.0, `digest_domain` `omni.foundation.context-envelope.v1`, `typ` `omni-context-envelope+jws`), but never touches a private key and never signs; its output is byte-identical to `signContextEnvelope` for the same payload and kid. Malformed payloads, non-canonical kids and non-64-byte signatures are rejected with `invalid_request`.
- `parseJson(rawBytes, { safeNumberRange? })` is the existing strict contract JSON parser (fatal UTF-8, BOM, duplicate-key, lone-surrogate, non-finite and RFC 8785 unsafe-integer rejection) now also exported from the package root, so Node consumers do not duplicate strict JSON parsing.

`expressionAttenuates` / `dataScopeAttenuates` stay package-internal (never exported from the root) and the frozen S04 `ReplayGuard` / `InMemoryReplayStore` sync test adapters remain unchanged.

## LocalPep 语言中立求值器（FS-03）

`@foundation/sdk-core` 加性导出 `evaluateLocalPepDecision(input)`（及类型 `LocalPepDecisionInput`、`LocalPepDecisionResult`、`LocalPepDecision`）、`validateLocalPepBundleBindings(bundle, type_map, request_action)` 与常量 `DECISION_INPUT_SCHEMA = "omni.foundation.local-pep-decision-input.v1"`。两者只做语言中立纯计算：无 Node API（不导入 `node:*`）、无 I/O、无新依赖，复用 `policy.ts` 中经 `export` 暴露的既有内部助手（仅加 `export` 关键字，未新增 import、未改变 `policy.ts` 静态 import 闭包与既有根导出）。`validateLocalPepBundleBindings` 与 `evaluateLocalPepDecision` 共用同一冻结 bundle 归一化序列（`policy.ts` `executePolicyDecision` 语义），在 FS-03 接受期以 bundle 级 `resource_attribute_type_map` 执行类型绑定表达式校验（T17 / 计划 §5.2 步骤 6）；成功返回 `void`，失败抛与 Python `_validate_decision_bundle` 一致的稳定 `ContractError`，不产生 `Decision`。

输入为闭合对象 `{schema, bundle, type_map, environment, workload_id, registration_snapshot, effective_now, authorization_baseline, max_instructions, max_duration_ms, freshness}`；输出为确定性决策投影 `{decision, effective_category, approval_required, data_scopes, field_projection, matched_rule_ids, reason_code, freshness_bound_ms, valid_until, effective_deadline}`，或抛出稳定 `ContractError.error_code`。求值覆盖 `PRINCIPAL_DIGEST`/`USER_ID`/`MEMBERSHIP_ID`/`ORG_UNIT_ID` selector 与 `module_ids`、`OrgUnitRecord.state=ACTIVE` 与时间窗、`RegistrationSnapshot` 当前 MANIFEST/WORKLOAD 状态（MICROFRONTEND 不影响 API）、签名 `effective_category` 的 FRESH/CRITICAL fail-closed、300/60 秒与 `valid_until`/scope `not_after`/future skew 等号边界、DENY 优先、baseline DataScope AND-root 缩窄与 field projection、指令预算与缺失属性 `runtime_evaluation_error`。共享向量 `conformance/local_pep/vectors/decisions.json` 由 sdk-core、Python SDK 与 Node SDK 逐条比对一致。真实平台互操作、完整 provenance proof 与 fresh/审批运行时保持 UNCOVERED。
