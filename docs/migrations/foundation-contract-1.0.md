# Foundation Contract 1.0 迁移与兼容说明

## RegistrationFacts 初始全集修正

本次变更是**未冻结 Contract 1.0 初始全集的缺漏修正**，不是已发布契约的 minor 升级。权威设计原来已要求 `RegistrationStateRecord` 表达 `DISABLED`，fresh 二次检查也要求拒绝该状态，但 `RegistrationFacts.manifest.state` 漏列了它。当前没有真实已发布的 RegistrationFacts 数据、GA 消费者、Release 或 tag，因此直接在初始全集中闭合定义，**没有既有 RegistrationFacts 数据迁移**。

该前提是实施和审查的阻塞条件。一旦发现真实已发布 RegistrationFacts 数据或 GA 消费者，必须立即停止受影响路径并重新进行兼容决策，不得继续套用本说明，也不得用私有映射或兼容层掩盖差异。

## S02 Manifest/Resource/Action/URN 初始全集补齐

S02 在同一未冻结 Contract 1.0 初始全集中补齐 Manifest、WorkloadDescriptor、EnvironmentBinding、ReconciliationDescriptor、ManifestSet、ResourceDescriptor/ResourceAttribute、ActionDescriptor/EffectiveActionDescriptor、ApiDescriptor/ApiOperation/SdkRequirement、HookDescriptor、MicrofrontendDescriptor/CSP、EventDescriptor/DataSchema/EventSchema、UsageMeterDescriptor、NamespaceOwnership 以及既有 WorkloadRegistrationDescriptor 的闭合嵌套对象。当前仍没有真实已发布 Contract 1.0 数据、GA 消费者、Release 或 tag，因此本切片没有数据迁移；它不是 minor 升级，也不建立默认值或兼容层。

若发现真实已发布数据或 GA 消费者，必须停止受影响路径并重新进行兼容决策。`contract_version` 保持 `1.0`，`min_reader_minor`/catalog `reader_minor` 保持 `0`，既有 feature 集仍为 `approval-grant-v1` 与 `resource-instance-digest-v1`。T01 的 RegistrationFacts Manifest 四态读取、仅双方 ACTIVE 可执行以及 workload 三态不变规则继续有效。

S02 实现的语义是：

- Manifest、ManifestSet、EffectiveActionDescriptor、ApprovalRequestOperation/Payload 和 EventSchema 使用各自 domain-separated canonical bytes/digest；同一 revision 的不同内容不能复用旧 digest。
- `declared_category` 不能降低，Policy/Hook 强制审批只能提升到 `CRITICAL_APPROVAL`；非 critical 的类别改写和扩大 stale 窗口均失败。
- ApprovalRequestOperation 与 Payload 分别计算 digest，拒绝结果不得保留 partial derived digest。
- URN 与 namespace 按严格小写 ASCII、精确 segment 和 ownership 范围校验，不执行大小写折叠、Unicode 修正、punycode 改写或 namespace 提升。
- `manifest_submission` 只返回 `ACCEPTED` 或 `IDEMPOTENT`；拒绝不返回 status。其余未知 operation、source 路由或额外输出字段 fail-closed。

全部新 schema、OpenAPI components、Python/TypeScript 类型和语言中立向量由同一 Wire 机器块生成。当前 catalog identity 为 `sha256:38711c475a68858e7d4c3ced0b36e3d71a822966e9f522ef740451b99b66cac8`，catalog 文件 SHA-256 为 `sha256:5da721e24356dc6dd7931e75c1dd5613692cf72c3cba4f4a57dda0bb716fae90`，OpenAPI SHA-256 为 `sha256:98ad5fdc163869b7e3b8e82cf9573116254c35a36abea218a17a948a3b667fde`。catalog 包含 26 个 schema、7 个向量文件和 1 个 OpenAPI，共 34 个制品。历史六文件仍为 170 条（41 accepted / 129 rejected）；Manifest 为 103 条（27 accepted / 76 rejected），总计 273 条（68 accepted / 205 rejected）。

第二轮契约修复把 `module_namespace` 固定为必填的小写反向域名，并作为 Manifest 事件名域的来源；事件类型必须落在该 namespace 下，且该 namespace 必须有由同一 `publisher_id` 声明的 ownership。`namespace_validate` 同时支持直接 namespace 候选和委托前缀，因此 module namespace 不借用 resource/action URN 的临时豁免。EventSchema 必须显式闭合、拒绝空节点，`required` 只能引用已声明属性，`properties` 的每个值必须是 schema 对象；字符串、数字、数组、布尔值或 null 不能占据 property schema 位置。完整 `event_type` 使用 full segment 文法 `(?:[a-z][a-z0-9-]{0,62}\\.)+[a-z][a-z0-9-]{0,62}`：每个点分段长度为 1..63 字节，首、中、尾都不能为空，数字不能作为任一段首字符，并仍必须位于 `module_namespace` 下。`created_at`、namespace 的 `valid_until` 和 `effective_now` 必须使用 `YYYY-MM-DDTHH:mm:ss.sssZ`：UTC、字面量 `Z` 且恰好三位毫秒；无毫秒、四位毫秒、年份 `0000`、非 UTC offset 和 naive 时间均拒绝。Manifest submission 拒绝低于既有 revision 的提交、超过当前 reader minor 的 `min_reader_minor` 和未知 feature；尚未覆盖的 reader 应等待升级，而不是忽略或降级。

同一轮还固定：Manifest/Microfrontend 签名数组中的重复 `kid` 拒绝；JWS protected header 仅支持 RFC 7797 已注册 `crit:["b64"]` 与 `b64:true` 组合，`b64:false` 和未知 crit 扩展拒绝。此校验只检查 Compact protected header 结构，不执行生产 TrustBundle 查找或密码学验签。`workload.key_thumbprints` 可省略但一旦出现必须唯一；`NamespaceOwnership.tenant_id`/`delegation_id` 用字段缺席表示无值，不得写 `null`；Approval target 的空数组投影被禁止，而 `null` 表示未限制；Foundation action 必须满足最低风险（create/update 至少 `LOCAL_WRITE`、副作用与幂等，delete 至少 `LOCAL_WRITE`，manage 至少 `FRESH_SENSITIVE`，execute 不得为 `PUBLIC_NONSECURITY`）；同一 action 的冲突 approval Hook 拒绝。这里只实现 Manifest/Resource/Action/URN 的声明级校验，Policy 决策引擎、Hook 执行、事件发布/消费运行时及真实 Approval 组件仍为 **UNCOVERED**。

F-03 将 OpenAPI components 作为独立 JSON Schema 交付：26 个 components 全部通过标准 Draft 2020-12 metaschema 校验，18 个保留本地 `$defs`，所有 `$id` 移除，component 内 `#/$defs/...` 引用机械改写为 `#/components/schemas/<name>/$defs/...` 并从文档根解析。conformance 必须拒绝非法 component schema、含非空 fragment 的 `$id` 或残留 `$id`；这些检查只证明组件结构可解析，不代表 OpenAPI 路径已有真实 HTTP handler。

## S03 Principal/Execution/ActorAssertion/Delegation 初始全集补齐

S03 仍在未冻结 Contract 1.0 初始全集中补齐，不建立已发布数据迁移或兼容层。新增 `PrincipalContext`、`ExecutionContext`、`ActorContext`、`AssertionExecutionFacts`、`AssertionActorContext`、`ActorAssertionReference`、`ActorAssertionVerificationEvidence`、`ActorAssertion`、`ExternalSubject`、`FieldProjection` 与 `DelegationGrant`。`contract_version` 和 reader minor 保持 `1.0`/`0`，既有 feature 集保持不变。

S03 的语义边界是：

- Principal digest 覆盖完整稳定身份输入；session、delegation 和角色变化不得重写 principal。
- Execution digest 覆盖完整 `{schema,contract_version,principal_digest,session,delegation,assertion_reference,identity_revision,identity_epoch,extensions}`，任一字段变化必须改变摘要。
- ActorAssertion body 只含顶层 `issuer` 与 `AssertionActorContext`；不得含 assertion digest/reference、Execution digest、重复 session/delegation/identity 副本或原始凭证。验签通过后，由实际 JWS `kid` 对应 key 的 RFC 7638 thumbprint、body issuer 和完整 body digest 生成 reference，再合成 ExecutionContext/ActorContext。
- ExternalSubject 摘要只含 `{issuer,subject}`；`VerificationEvidence` 不复用 assertion digest，也不接收原始 token/cookie/bearer。
- DelegationGrant 的 issuer/audience/proof 与 grantor principal 交叉绑定；proof trust lookup 同时返回经注册材料验证的实际 signer workload，非根 child 的每个 proof 必须等于 parent `delegate_workload_id`，同一 principal 下的另一 workload 不能拼接下一跳。Chain 必须 root→leaf 连续、无环、digest 一致，并且 action/resource/audience/字段投影/时间窗口/depth 只能收缩。当前状态引用由调用方提供，父节点撤销、禁用或过期使整链失效。
- S03 不提供独立 `SERVER_SESSION` principal；PolicyExpr/DataScope 字段只接受 null，完整策略/数据范围缩权属于 S05，8.5 FenceEvidence 的独立 verification evidence domain 留后续实现。

S03 完成时 catalog identity 为 `sha256:831eecf2517f62e1b90554c643192bb4b173d40f27e1e864912bf3e7bb53cbf5`，catalog 文件 SHA-256 为 `sha256:1ddbe938a7a4c109c3bf66cf3827aea906af09ef07ed4124fac7e65a86686277`，OpenAPI SHA-256 为 `sha256:b25f55c62e5e9db8f3be98cf7163c89b2c55eed35dfa2ed267b69f66b590812c`，identity 向量文件 SHA-256 为 `sha256:51120d05001f4c12d59cbe370c40248debb8496231a916934c0f6ab67e74ce4f`。catalog 包含 37 个 schema、8 个向量文件和 1 个 OpenAPI，共 46 个制品；总向量 337 条（82 accepted / 255 rejected），其中 S03 为 64 条（14 accepted / 50 rejected）。

## S04 Context Envelope/Scope/RequestBinding/Replay/Async 初始全集补齐

S04 继续在未冻结 Contract 1.0 初始全集中补齐，不建立已发布数据迁移、兼容读取层或默认值。新增 `ContextEnvelope`、`AuthorizationScope`、`ResourceFacts`、`ActionInvocation`、`RequestBinding`、`SemanticHeaders`、`HTTPBody`、`ReplayRecord`、`NonceRecord` 与 `AsyncContextRecord`，并复用 S03 `FieldProjection`。`contract_version`、reader minor 与既有 feature 集保持不变。

S04 的语义边界是：

- Context Envelope 只引用已验证 ActorContext 的 principal/execution facts，不复制原始身份、授权原文或凭证；`scope_digest`、重复身份/action 字段、原始 token/cookie/bearer/API Key、NaN 与未知字段均拒绝。Envelope 和 AsyncContextRecord 使用不同 JWS typ/用途，真实 Ed25519 验签通过注入 trust view 完成，并检查 issuer/workload/audience/key 状态、完整 payload 与签名用途；生产 TrustBundle/bootstrap 和当前 workload key/registration 状态仍不在本片。
- AuthorizationScope 固定绑定 action、resource type、COLLECTION/INSTANCE selector、DataScope、字段投影、freshness、approval、deadline、operation、payload 与完整 ResourceFacts 摘要。最小权限只能机械结构衰减；action/resource/operation/payload/完整 facts 必须相等，不得把 collection 与 instance 混用或从派生 digest 反推 scope。`ActionInvocation.expected_scope` 必须是 `VerifiedAuthorizationScope` provenance seal：普通执行由已验签 Envelope 生成，审批申请由受信派生器生成；裸 dict、普通对象、序列化 scope、仅自报摘要或伪造 seal 均拒绝。
- RequestBinding 绑定大写 method、规范 absolute URI、原始 query 顺序、HTTP body 原始字节、semantic headers 与 operation digest。path/query/header/body 任一变化、content-type 与 body 不一致、重复或空 header 值、敏感 header、重复 query name、空 query item、userinfo/fragment/backslash/编码点段和 body 降级为 parsed JSON 均拒绝。凭证扫描按结构路径做精确豁免，只有明确的 `authorization_scope` 与 `token_id_digest` 结构位置可通过；extension 或 semantic header 使用同名键不能绕过。其他键名先按 camel/kebab/snake 边界统一识别，access/auth/token/secret/credential 语义即使不含 Bearer 值也不能进入摘要。HTTPBody raw bytes 只作为私有同调用状态，线对象和日志/`repr`/异常/诊断不出现 raw，且不提供公共 raw getter；content type 限制 1..256 字符。
- ReplayStore owner 为 `(iss,aud,jti)`，NonceStore owner 为 `(purpose,nonce)`；两者不可互换，key 相同但 request binding 不同也拒绝。所有受保护请求（含 `LOCAL_READ`、`LOCAL_WRITE`、fresh 与审批）均消费 jti，只有经已验证 Context/Scope、已验证 EffectiveActionDescriptor 与无 session/delegation/assertion 的 CALLER_ONLY ActorContext 共同派生的 `PUBLIC_NONSECURITY` 可豁免，consume 不接受调用方 allow flag。业务幂等重试使用新 jti 和同 Idempotency-Key。共享 audience 的多 tenant/caller mapping 仍为 UNCOVERED 注册事实源，tenant 不能由 audience 推导。当前 `InMemoryReplayStore`/`InMemoryNonceStore` 仅为 test adapter。
- AsyncContextRecord 独立签名完整 actor、scope、原请求绑定、原 workload、原 deadline 与材料位置，不含派生 `scope_digest`、原始凭证或原 Envelope JWS。纯记录验证只校验签名、结构、原 workload 与记录自身绑定；restore/admission 必须强制 current actor。恢复时从 `authorization_scope` 重算摘要，按机械缩权、当前身份/注册状态和新 deadline 重新验证；session/delegation/assertion presence 必须双向一致，原 null 时 current 必须 null，原非 null 时 session/delegation 必须完整 canonical 对象相等，assertion reference 必须完整相等。伪造、篡改、跨 actor/operation/revision、单边 null 或过期 continuation 均拒绝。
- Context Envelope 保留 schema NumericDate 上界；语言原生时间转换溢出统一返回 `invalid_request`，不得泄漏 `ValueError`/`RangeError` 或在失败前产生副作用。 Python 仅用模块私有 WeakKeyDictionary 按对象身份登记 verified 对象，registry 只存私有 canonical bytes；实例不保存 security snapshot，反射、替换公开字段或 re-copy 不能伪造 provenance；Replay/异步只从 registry 派生校验输入。

S04 完成时的 Wire source SHA-256 为 `sha256:8e69cad0a841c12e9a1047057b9ee6ab78d2b5679d0e7dd5bd816108b26d440a`，catalog identity 为 `sha256:e980ec05bfbfab772427905608935c0d7aa03f7c2ace334398e85fc5b4e29817`，catalog 文件 SHA-256 为 `sha256:434fa7c6c841b3bd73b6356857b93f01611a544c1df4ccbea9ce08061c77c394`，OpenAPI SHA-256 为 `sha256:620335b3fa460c07eac29a35ab56695768d7965288051bee2eb59a730f3c16e9`，S04 向量文件 SHA-256 为 `sha256:d61626f6ab5212291c4dae327f64a1d1c53cb845dea67314c2258026d185fa24`。该阶段 catalog 包含 47 个 schema、9 个向量文件和 1 个 OpenAPI，共 57 个制品；连同 catalog 文件共 58 个可复算文件。总向量 395 条（98 accepted / 297 rejected），其中历史六文件保持 170 条（41/129），S04 为 58 条（16/42）。

## S05 Policy/RBAC/AST/DataScope 初始全集补齐

S05 继续在未冻结 Contract 1.0 初始全集中补齐，不建立已发布数据迁移、兼容读取层或默认值。新增 `PolicyScope`、`PolicyBundle`、`PolicyDependency`、`PolicyFragment`、`PolicyRule`、`RoleDefinition`、`RolePermission`、`RoleBinding`、`PolicyHead`、`PolicySource`、`PolicyComposition`、`PolicyRBACInput`/`PolicyRBACInputs`、`PolicyExpr` 与 `DataScope`。`contract_version` 与 reader minor 保持 `1.0`/`0`。

S05 的语义边界是：

- PolicyScope 固定 GLOBAL/TENANT/CALLER 条件组；PolicyBundle 必须是目标 scope 的完整合成结果，按 GLOBAL→TENANT→CALLER 使用精确 `policy_dependencies`，拒绝跨 tenant/caller 的 role、binding、permission、condition、DataScope、template 或 source 标识。
- RBAC 编译固定 compiler owner/version/revision；完整 RBAC input digest 包含未生效和非 ACTIVE 输入，输出规则只来自有效 role/binding，同一 compiler 身份和 binding revision 逐字节可复现。任何适用 DENY 优先于 ALLOW/APPROVAL_REQUIRED；审批、错误、缺字段和无规则默认 DENY。
- PolicyHead 绑定 content、compiler、dependencies 与 composition；同 scope/revision 不同 digest、回退、缺口和恢复检查点不一致均 fail-closed。
- PolicyExpr 只接受闭合白名单算子/来源，执行类型、null、规范 AND/OR、节点、深度、fanout、字符串、序列化、属性和指令预算；DataScope 是其更小预算的子集。业务必须在分页、计数、聚合、排序、导出和逐条读取前编译并校验 mapping digest/字段/类型/feature，失败不得先查询后过滤。
- HookDescriptor 同时接受 legacy `{operator:"TRUE"}` 和完整 PolicyExpr。DelegationGrant 的 `resource_constraints`、`data_scope`/`data_scope_digest` 与 AuthorizationScope 的 `data_scope`/`data_scope_digest` 支持 null/null 或同时非空；非空摘要必须精确匹配，跨 hop 只允许父级等值或 `AND[parent,extra]`。
- 第 1 轮审查后的补强要求 DIRECT source digest、manifest-set、RBAC dependency/input 和 feature closure 在双 SDK validate/decision 内重算；canonical 集合排序不依赖 locale；冲突 RBAC 输入拒绝；Head 保持同 scope 且 compiler provenance 不降级；编译要求显式有效时间；运行期 AST 必须已规范；selector 与 dispatcher 的缺字段/null 错误稳定映射。
- 第 3 轮新增 `PolicyCompileInput`：`resource_attribute_types` 是 resource-type URN 数组，`resource_attribute_type_map` 是 attribute-name→type 映射，两字段同时必填并由生成 JSON Schema 与 Contract 双重闭合；旧单字段形输入拒绝。`STRING_SET` 按完整元素 JCS bytes 排序，逆序写值在 canonical/digest 前稳定规范化，AND/OR 仍严格 canonical；DataScope features 精确推导；fragment 重复 identity 拒绝；inactive binding 只作为历史 RBAC digest 材料，不解析 stale role revision。

当前 Wire source SHA-256 为 `sha256:30659f2210756f223f2e4a8bbb364ed0de42eecf93b16916fefc79bd11c10de1`，catalog identity 为 `sha256:968b973b5018dae944a52b21c8229d818345ebe023d4ad7e259471128a73461d`，catalog 文件 SHA-256 为 `sha256:e3c031a35c1de5fb690c815c68e56fed87a29cae2a58e436068ab8695d48b2e5`，OpenAPI SHA-256 为 `sha256:0f5212d1d9d016ded2155857a4705c253ff8d2bb2409d436f492fe8cf82d256a`，Policy 向量文件 SHA-256 为 `sha256:b0b2a3689759c341dfab4fba1a3e479a281318ec667a2ce227c3dcab35e9285e`。当前 catalog 为 63 份 JSON Schema（61 个顶层 object）、10 个向量文件、74 个 artifacts（连同 catalog 共 75 个生成 JSON 文件）、487 条向量（130 accepted / 357 rejected），其中历史六文件 170 条（41/129）、Manifest 103 条（27/76）、身份 64 条（14/50）、S04 58 条（16/42）、S05 Policy 92 条（32/60）。第 3 轮相对 Policy 第 2 轮新增 16 条，accepted +7、rejected +9；Python wheel、sdist 与 npm tarball 三个隔离消费者必须分别执行 92 条 Policy 向量并各得到 32 accepted / 60 rejected。

## 线与执行语义

RegistrationFacts 是只含 `{manifest,workload}` 的闭合对象，不含 `microfrontends`，也不额外增加 `schema` 或 `contract_version` 字段。

| 对象 | 可解析状态 | 可执行条件 |
| --- | --- | --- |
| `manifest` | `ACCEPTED`、`ACTIVE`、`DISABLED`、`REVOKED` | 仅 `ACTIVE` |
| `workload` | `ACTIVE`、`DISABLED`、`REVOKED` | 仅 `ACTIVE`；没有 `ACCEPTED` |

读取合法状态与执行授权是两个独立步骤。`registration_facts_read` 接受上述合法线值；`registration_facts_execute` 在相同 schema、摘要和跨对象绑定之上，仅允许双方 `ACTIVE`。Manifest 的 ACCEPTED/DISABLED/REVOKED 和 workload 的 DISABLED/REVOKED 都是可读取但不可执行的事实。不得把 DISABLED 映射成 REVOKED，也不得把缺失状态默认成 ACCEPTED 或 ACTIVE。

`expected_manifest_digest`、`expected_workload_id` 和 `registration_facts_digest` 分别是 EffectiveActionDescriptor、请求 workload 和 FenceAttestation exact component 的探针绑定输入，不进入 RegistrationFacts 线对象或摘要。完整对象摘要仍为 `SHA-256("omni.foundation.registration-facts.v1" || 0x00 || RFC8785(value))`。

| 拒绝原因 | 稳定错误码 |
| --- | --- |
| 非闭合结构、未知/缺失状态、额外字段、绑定参数语法错误 | `invalid_request` |
| 格式合法但 exact digest、Manifest/action 或 workload/request 绑定不符 | `integrity_error` |
| 合法非 ACTIVE 状态用于执行 | `forbidden` |

所有拒绝均不得产生业务写入、Grant 扣次、Permit 签发、成功审计或外部发送；拒绝探针的 canonical bytes 和 digest 均为空。

## 兼容性不变量

- `contract_version` 保持 `1.0`，`min_reader_minor`/catalog `reader_minor` 保持 `0`。
- 既有 feature 集不变，不新增 feature，不升级 minor。
- 不建立 DISABLED 到 REVOKED 的映射、状态默认值或兼容层。
- 完整 Contract 1.0 读者从初始全集起即必须支持 Manifest 四态；其他对象和 workload 状态语义不变。
- 新 schema、OpenAPI components、catalog、双语言类型和语言中立向量必须由同一 Wire 机器块及各自固定生成器产生，不得手改生成物。

RegistrationFacts 切片保持 25 条（7 accepted / 18 rejected），并包含在历史回归中。Python wheel、Python sdist 和 npm tarball 的三个隔离消费者分别执行当前 catalog 的全部可运行向量，包括 S05 的 92 条 Policy 公共 API 向量；每端必须得到 32 accepted / 60 rejected。制品级失败明细和报告哈希以 conformance 日志为准。

## 验证与回退

安装、生成、漂移检查和 Contract 测试：

```bash
uv sync --project contract --frozen
uv run --project contract --frozen foundation-contract generate --source docs/design/foundation/wire-contract.md --output contract/generated
uv run --project contract --frozen foundation-contract generate --source docs/design/foundation/wire-contract.md --output contract/generated --check
uv run --project contract --frozen foundation-contract validate --catalog contract/generated/catalog.json
uv run --project contract --frozen pytest contract/tests
```

SDK 生成/测试和跨语言 L0 使用根 [README](../../README.md) 与 [CONTRIBUTING](../../CONTRIBUTING.md) 中的完整命令；S05 示例入口为 `sdks/python/examples/policy.py` 和 `sdks/typescript/examples/policy.mjs`，S04 Context 示例继续保留。回退本变更时必须从同一 Wire 源重新生成并复核完整生成 diff，不能只还旧 catalog digest、部分 schema 或单一语言实现。

## 仍未覆盖

`registration_revision` 的首次分配值、并发和恢复分配规则仍为 **UNCOVERED**。显式 revision 的 schema/golden 只证明语法与摘要，不选择首值 0/1、默认值或生产分配算法，并继续阻断生产注册分配。

S05 Policy/RBAC/AST/DataScope 与 ContextEnvelope/AsyncContextRecord 已完成本地纯语义、双语言公共入口和隔离制品 L0；真实 Policy 服务、持久策略 DB/cache、真实业务 DataScope 数据源/SQL 执行器、生产 TrustBundle/bootstrap、当前 workload key/registration 状态、持久 Replay/NonceStore、跨实例原子性、重启与灾备恢复、真实 HTTP/MCP/WebSocket 传输仍未覆盖。Trust/Fence/Approval/Grant/Permit、真实 IdP/Foundation/Core/Postgres/Collector、Event/Audit/Usage 全量路径、完整 L2/L3、生产部署与准入、安全、性能、灾备、供应链发布和 GA 均为 **UNCOVERED**。S05 L0 结果不能替代这些证据，也不能外推为 FC-ALL、FS-00、FP-00、Core/SDK GA 或 OP261 完成。
