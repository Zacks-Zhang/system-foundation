# @foundation/sdk-core

FC-03C 的 Node.js Foundation 契约消费包。线类型、closed schema 常量和契约元数据均由 `catalog.json` 及其 catalog 指定的全部 JSON Schema 动态生成；不维护第二套手写字段模型。当前 S02–S05 使用 Wire source SHA-256 `sha256:30659f2210756f223f2e4a8bbb364ed0de42eecf93b16916fefc79bd11c10de1`、catalog identity `sha256:968b973b5018dae944a52b21c8229d818345ebe023d4ad7e259471128a73461d`、catalog file SHA-256 `sha256:e3c031a35c1de5fb690c815c68e56fed87a29cae2a58e436068ab8695d48b2e5`、OpenAPI SHA-256 `sha256:0f5212d1d9d016ded2155857a4705c253ff8d2bb2409d436f492fe8cf82d256a` 和 Policy vectors SHA-256 `sha256:b0b2a3689759c341dfab4fba1a3e479a281318ec667a2ce227c3dcab35e9285e`，生成 63 份 JSON Schema/74 个 artifacts（连同 catalog 共 75 个生成 JSON 文件），并提供 Policy/RBAC/AST/DataScope、RFC 8785、Manifest/ManifestSet、EffectiveAction、审批请求摘要、URN/namespace、RegistrationFacts、身份、Descriptor digest、Context Envelope/RequestBinding/Replay/Async Context 与 Ed25519 Compact JWS 语义。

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

`--check` 比较完整期望文件集，手改、漏生成和额外文件都会失败，且检查过程不写文件。生成器从 catalog 枚举全部 JSON Schema，递归输出 root schema 与 `$defs` 类型，支持本地 `$ref`、`anyOf`/`oneOf`/`allOf`、nullable/type 数组、闭合对象和有界 map；未知类型构造直接失败，不生成 `any` 隐藏问题。生成物记录原始 catalog 字节的 SHA-256、catalog 自身的 `catalog_digest`，以及每份 schema 的 catalog 路径和原始字节 SHA-256。每份 schema 的 `x-catalog-digest` 必须与 catalog 一致。

## 构建与测试

```sh
npm ci
npm run typecheck
npm test
npm run build
node scripts/check-package.mjs
```

当前 10 份向量文件共 487 条（130 条接受、357 条拒绝）；其中 Policy 92 条（32 条接受、60 条拒绝）、Manifest 103 条（27 条接受、76 条拒绝）、身份 64 条（14 条接受、50 条拒绝）、S04 Context 58 条（16 条接受、42 条拒绝）、Descriptor JWS 75 条（6 条接受、69 条拒绝）、RegistrationFacts 25 条（7 条接受、18 条拒绝），历史 T01 为 170 条（41 条接受、129 条拒绝）。第 3 轮相对 Policy 第 2 轮新增 16 条，accepted +7、rejected +9。`dist/conformance.js` 是本地 probe：

```sh
node dist/conformance.js \
  --catalog ../../contract/generated/catalog.json \
  --vector ../../contract/generated/vectors/registration-facts.json
```

TypeScript 使用 NodeNext ESM 和 `tsc`，构建输出 `dist`，包含声明文件且不包含 source map。npm 生产 tarball 固定为 24 个文件，包含 `dist/policy.js`、`dist/policy.d.ts`、`dist/manifest.js`、`dist/manifest.d.ts`、`dist/identity-context.js`、`dist/identity-context.d.ts`、`dist/context-envelope.js` 与 `dist/context-envelope.d.ts`，不包含 probe、test-only trust 适配器、生成器、测试、向量、fixture 或上游 contract 文件，也不暴露 conformance bin 或 export。

`scripts/check-package.mjs` 使用真实 tarball 在空目录安装，核对固定文件集、依赖和公共导出，并执行 Manifest、身份与 Context consumer 路径；它不导入 Policy API，也不执行 Policy 向量。Policy 的 wheel、sdist、npm tarball 三制品验证由 `conformance/check-isolation.sh` 完成：三个隔离消费者必须分别执行 92 条 Policy 向量，并各得到 32 accepted / 60 rejected。

## Principal / Execution / ActorAssertion / Delegation API

`identity-context.ts` 只消费 catalog 生成的闭合 schema，并复用 RFC 8785 canonical bytes、Ed25519 Compact JWS、`ContractError` 和纯函数边界：

- `principalContextMaterial` / `executionContextMaterial` / `externalSubjectMaterial` / `fieldProjectionMaterial` 返回规范字节和域分隔摘要；`principalContextDigest` 等短入口只返回摘要。
- `validateActorContext` 重算完整 principal 与 execution 两类摘要，并要求外层的两条摘要、嵌套事实和 principal 投影一致。
- `signActorAssertion` 只签名去除 `signatures` 的 assertion body；`verifyActorAssertion` 先按调用方实际 issuer 与 Compact JWS `kid` 取 key、验签和核对原始 canonical payload，再从实际结果生成唯一 assertion reference 和完整 ExecutionContext/ActorContext。
- `delegationBodyDigest` / `delegationChainDigest` 分别计算完整 grant body 与 root-to-leaf digest 链；`signDelegation` 生成单跳测试可验签结构；`validateDelegationChain` 校验无环连续链、audience、时间窗口、严格递减深度、当前状态引用、action/resource/field 子集、PolicyExpr resource constraints、DataScope/digest 和 signer principal。非空 DataScope 必须是父级等值或 `AND[parent,extra]`；null/null 继续合法。`DelegationProofTrustView` 必须同时返回 public key、canonical signer principal digest 和 exact signer workload ID。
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
- `validateResourceFacts`、`validateAuthorizationScope` 与 `attenuateAuthorizationScope` 把 action/resource/instance/facts/field projection 绑定到机械计算的域分隔摘要。collection 与 instance 不可互换，实例摘要必须由独立事实提供，`field_projection_digest` 不能反过来扩大 scope。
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

本片没有复制身份事实或以 `scope_digest` 代替 scope。credential/auth 字段按 kebab-case、snake_case 和 camelCase 归一后，按秘密与认证语义拒绝；`privateKey`、`token`、`raw_token`、`opaque_token`、`authorizationScope`、`x-auth-token`、`x-access-token`、`x-api-token`、`authorization-scope`、`token-id-digest` 等别名不能进入线对象、extension、semantic headers、JWS payload 或摘要输入。NumericDate 超出可解析的四位 UTC 年历时稳定抛 `ContractError("invalid_request")`。真实 Policy 服务、持久策略 DB/cache、真实业务 DataScope 数据源/SQL 执行器、TrustBundle/Snapshot/Fence、真实 HTTP 服务、共享 audience 的多 tenant 生产映射、真实 IdP/Postgres/Collector、持久 ReplayStore/NonceStore、真实传输和生产准入仍为 UNCOVERED。原始 token、cookie、bearer/API key 和 JWT 不得进入 Context/Actor/Async 线对象。

## Policy / RBAC / AST / DataScope API

`src/policy.ts` 复用 catalog 生成的闭合 schema、canonical JCS、domain-separated digest 和 `ContractError`，从包公共入口导出：

- `validatePolicyScope` / `policyScopeRank`：验证 GLOBAL/TENANT/CALLER 条件组和固定合成顺序。
- `normalizePolicyExpr` / `validatePolicyExpr` / `evaluatePolicyExpr` / `policyExprDigest` / `validateHookExpression`：校验算子、来源、字段和预算；Hook 同时接受 legacy `{operator:"TRUE"}` 与完整 PolicyExpr。
- `validateDataScope` / `dataScopeDigest` / `compileDataScope` / `runDataScopedQuery` / `attenuateDataScope`：先校验 mapping/feature/类型/digest，再生成语言无关 plan；查询动作只能消费该 plan，跨 hop 只允许父级等值或 `AND[parent,extra]`。
- `policySourceDigest` / `policyCompositionDigest` / `policyRbacInputsDigest` 与对应 material 入口返回可独立复算的 preimage 和摘要。
- `validateRolePermission` / `validateRoleDefinition` / `validateRoleBinding` / `compilePolicyFragment` / `policyFragmentDigest` / `compilePolicyBundle` 执行 RBAC 过滤、逐 binding×permission 规则生成和 GLOBAL→TENANT→CALLER 完整合成。
- `validatePolicyBundle` / `evaluatePolicyBundle` / `validatePolicyHead` 校验 source/composition/RBAC/ManifestSet/content digest、DENY 优先、恢复检查点和单调性。
- `validateDelegationConstraints` 校验 DelegationGrant 的 PolicyExpr/DataScope 摘要成对关系；`validateAuthorizationDataScope` 校验 AuthorizationScope 非空 DataScope 与 `scope_digest`。

第 1 轮独立审查后的策略硬化语义为：

1. DIRECT 规则的 `source_digest` 在 SDK 内按 canonical source preimage 重算，并要求 `rule_revision == source_revision`。
2. 完整重复或 revision identity 冲突的 RoleDefinition/RoleBinding 直接拒绝，结果不随输入数组顺序变化。
3. RBAC scope、role、binding、permission、rule 和集合字段只按 RFC 8785 canonical 字节排序，禁止使用依赖 locale 的比较。
4. `rbac_inputs` 逐项绑定 `PolicyBundle.policy_dependencies` 的 scope 与 per-source RBAC digest；仅有总 digest 相同不能通过。
5. `manifest_set_digest` 在常规 validation 与 decision 中始终从 bundle 自有 rules/effective actions 重算；显式 Manifest action map 必须与实际 action 集精确相等。
6. `required_features` 从实际 ROLE_BINDING、PolicyExpr 和 effective actions 确定，未知或不可用 feature 直接拒绝，不能落到 ALLOW。
7. PolicyHead advance 要求 previous/current scope 相同；compiler owner/version/revision 与恢复依赖字段不得在后续 head 中降级。
8. RBAC 编译和非测试 dispatcher 要求显式有效时间；role/binding/rule 时间窗在输出规则前执行。
9. 运行期重新验证 AND/OR canonical 顺序与唯一性，不能借求值时的去重/排序容忍非规范 AST。
10. principal selector 对缺失或 null tenant 返回稳定的不匹配/ERROR→DENY，不泄漏属性异常。
11. 无序 feature 集合先规范化；Public compile input schema 对空 map 与缺字段语义一致，拒绝缺失的闭合输入。
12. Policy dispatcher 对缺字段、错误参数形状和内部 unpack 失败统一返回 `invalid_request`，不泄漏原生 Python 异常或无部分输出。
13. 包文档必须区分 `check-package.mjs` 的 Manifest/身份/Context consumer 覆盖与 `check-isolation.sh` 的三制品 Policy 覆盖；npm tarball 固定为 24 个文件，每端 Policy 覆盖为 92 条（32 accepted / 60 rejected）。

第 3 轮输入与 provenance 闭合进一步要求：`STRING_SET` 按完整元素的 JCS bytes 排序，逆序输入在 canonical/digest 前稳定规范化，AND/OR 仍严格 canonical；DataScope features 从实际 source、算子和映射精确推导；PolicyFragment 拒绝重复 identity；inactive binding 只参与历史 RBAC digest，不解析 stale revision；新增 `PolicyCompileInput`，`resource_attribute_types` 是 resource-type URN 数组，`resource_attribute_type_map` 是 attribute-name→type 映射，两字段必填并由生成 Schema 与 Contract 双重闭合。

构建后运行 policy 示例，展示 RBAC 合成、DENY 优先、错误映射 DENY、DataScope plan、legacy TRUE 和完整表达式：

```sh
npm run build
node examples/policy.mjs
```

从仓库根目录执行当前全部 Policy 向量的公共入口探针：

```sh
node sdks/typescript/examples/policy.mjs \
  --catalog contract/generated/catalog.json \
  --vector contract/generated/vectors/policy.json
```

## Descriptor JWS 边界

`signWorkloadRegistrationDescriptor` 对六字段 preimage 的 RFC 8785 字节签名。`verifyWorkloadRegistrationDescriptor` 先校验全部 Compact protected header，再通过调用方提供的同步本地 `WorkloadRegistrationTrustView` 查 key 并验完所有签名，最后解析 canonical payload、核对原始 payload digest 和 full Descriptor 的每个字段。`typ` 只要求非空字符串，不另设固定值 allowlist。

`workload_key_thumbprint` 是被注册 workload 密钥的标识，不是 Foundation 注册签名的 `kid`。实现不会用前者查找签名 key，也不会选择 `registration_revision` 的首次值。

依赖要求的 Node 下限为 22。当前包不实现生产 TrustBundle、bootstrap、远程 key URL 或真实注册密钥管理；这些仍是 UNCOVERED。测试私钥和 test-only root 只存在于测试与检查脚本中，不进入生产 tarball。
