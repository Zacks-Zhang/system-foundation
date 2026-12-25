# Foundation Contract 1.0 迁移与兼容说明

## B2 机器身份与 prose provenance 破坏性切换

本次按用户“不做兼容，直接实现”的决定，在未冻结的 Contract 1.0 初始全集内一次性切断旧整文摘要传播链。`catalog_digest`、`x-catalog-digest`、`CATALOG_DIGEST`、`source.sha256` 与旧整文身份均被直接移除，不提供别名、双字段、双读写、legacy fallback、Contract 1.1 预留分支或兼容窗口。`contract_version` 保持 `1.0`、`reader_minor=0`；catalog/schema/vector 从 `0.9.0` 推进到 `0.10.0`，Contract generator 从 `0.7.0` 推进到 `0.8.0`，Python/TypeScript generator 从 `0.5.0` 推进到 `0.6.0`。本次没有创建 Version、tag 或 Release，未授权发布，也未改变发布打包策略。固定 Wire 未被修改；其既有 `BEGIN/END GENERATED` 片段只作为 prose projection 处理，当前版本与生成 ABI 以 `generation-profile.json`、catalog 和 provenance sidecar 为准。

machine identity 只绑定 Wire 中显式、顶层、精确 `foundation-contract` fence 内的 125 个机器块，按 `source_id` UTF-8 字节排序后构造 `omni.foundation.machine-manifest.v1`，并以 `omni.foundation.catalog-machine-identity.v1` 域计算 RFC 8785/SHA-256。固定基线 KAT 为 machine identity `sha256:a36bd137eac6e9ec0f1c249a6e38bc86030c9099acacd730666c8dfd34fbc9e3`、Wire 原始文件 SHA-256 `7844c6563836140a625b80ba031e0502ea06d56237ec1eb9581c56910e6f9bed`、prose projection `sha256:f4e372f142abd52731505136ccb653293625ac282e3d395cb623675544c5fb84`、provenance `sha256:a23e6603a0da24bcd84f491ca20de71a6be7dcb0543c0f037a36a546f85aa508`。generation profile 独立冻结当前代码态生成输入（30 条 OpenAPI operation 及状态码/header/幂等规则、Problem 映射、`FORBIDDEN_SIDE_EFFECTS`、`MAX_REVISION`、`POLICY_WORK_UNITS_FORMULA`、向量 operation/绑定/错误规则与版本 ABI），digest 为 `sha256:eae6266e15837ab6234aaa6108087a73657cd670247e2174907f9f6ea98ae45d`，不进入 machine identity。

`contract/provenance/wire-source.json` 是独立、非语义 sidecar，记录 `source.path`、`source.file_sha256`、prose projection、按 `source_id` 排序的块行号/摘要、machine identity 与最终 `omni.foundation.wire-provenance.v1` 摘要；它不进入 catalog、JSON Schema、向量、OpenAPI 或 SDK 运行时生成物。纯 prose 修改只改变 provenance；format-only 保持 machine identity、prose projection、generation profile、语义生成树与 SDK generated 不变，同时确定性更新原始文件哈希与最终 provenance digest；机器事实变化改变 machine identity 并确定性重建受影响语义制品。`generate --check` 分别报告 semantic artifact drift 与 provenance drift。S05 `array-order.json` 只保留 machine identity、分类/约束与 inventory digest，prose 行号/quote/hash 迁至 `array-order-provenance.json`；314 条 Policy 语义及 26/4/22/9 结论保持不变。

消费者必须把 catalog 的 `machine_identity`、`generation_profile`、artifact hashes 与独立 provenance digest 分开读取；schema/vector/OpenAPI 使用 `x-machine-identity`/`x-generation-profile`，SDK 通过 structured identity/profile 绑定。任何旧整文身份、旧字段、未知算法/profile、缺失或篡改 sidecar、mixed-version catalog/SDK/vector 均 fail-closed。Python/TypeScript generated 由各生成器从同一 catalog 重建；Contract 124 个语义制品与 sidecar 由 `foundation-contract generate` 一次重建。两套 SDK generator 都在写出任何输出前按精确输入边界拒绝退休 `catalog_digest` 与 `catalog.source.sha256` 形状，不提供别名、双字段或迁移窗口；Python generator 对 catalog/schema 全部对象与数组递归拒绝任意层级的 `x-catalog-digest`，TypeScript generator 对结构化 catalog/source 旧字段和 schema 任意层级 `x-catalog-digest` 显式失败，并保持合法 machine identity、generation profile 与逐文件 artifact `sha256` 的既有权威。8 个 TypeScript runtime 的 strict Ajv 也不再注册该 keyword；policy runtime 的负控要求 schema 编译直接失败，不能以未知 keyword 警告后继续校验。

回滚只能整体回退本次原子变更，并同时回退 identity 内核、generation profile、Contract 语义生成树、sidecar、Python/TypeScript generated、Conformance/S05 与文档；不得只回退某一语言、某个 catalog 字段或单个生成树。不得回滚授权、审计、fence/identity epoch 等运行数据。包注册表历史、真实外部消费者、发布签名与信任根仍为 UNCOVERED；若发现真实已发布消费者，必须停止并按独立版本/兼容决策重新评估。

## RegistrationFacts 初始全集修正

本次变更是**未冻结 Contract 1.0 初始全集的缺漏修正**，不是已发布契约的 minor 升级。权威设计原来已要求 `RegistrationStateRecord` 表达 `DISABLED`，fresh 二次检查也要求拒绝该状态，但 `RegistrationFacts.manifest.state` 漏列了它。当前没有真实已发布的 RegistrationFacts 数据、GA 消费者、Release 或 tag，因此直接在初始全集中闭合定义，**没有既有 RegistrationFacts 数据迁移**。

该前提是实施和审查的阻塞条件。一旦发现真实已发布 RegistrationFacts 数据或 GA 消费者，必须立即停止受影响路径并重新进行兼容决策，不得继续套用本说明，也不得用私有映射或兼容层掩盖差异。

## S02 Manifest/Resource/Action/URN 初始全集补齐

S02 在同一未冻结 Contract 1.0 初始全集中补齐 Manifest、WorkloadDescriptor、EnvironmentBinding、ReconciliationDescriptor、ManifestSet、ResourceDescriptor/ResourceAttribute、ActionDescriptor/EffectiveActionDescriptor、ApiDescriptor/ApiOperation/SdkRequirement、HookDescriptor、MicrofrontendDescriptor/CSP、EventDescriptor/DataSchema/EventSchema、UsageMeterDescriptor、NamespaceOwnership 以及既有 WorkloadRegistrationDescriptor 的闭合嵌套对象。当前仍没有真实已发布 Contract 1.0 数据、GA 消费者、Release 或 tag，因此本切片没有数据迁移；它不是 minor 升级，也不建立默认值或兼容层。

若发现真实已发布数据或 GA 消费者，必须停止受影响路径并重新进行兼容决策。`contract_version` 保持 `1.0`，`min_reader_minor`/catalog `reader_minor` 保持 `0`，S02 本身没有新增 feature；当前 catalog 的 feature 集为 `approval-grant-v1`、`policy-ast-v1`、`policy-rbac-v1`、`resource-attributes-v1` 与 `resource-instance-digest-v1`（`resource-attributes-v1` 由 S05-02 登记，`policy-ast-v1` 与 `policy-rbac-v1` 由 FC-ALL-F3 登记）。T01 的 RegistrationFacts Manifest 四态读取、仅双方 ACTIVE 可执行以及 workload 三态不变规则继续有效。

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

## S05-01 阶段化 Policy operation 契约

S05-01 不迁移已发布数据，也不增加生产 callable。Wire 机器块一次声明最终 18 个 Policy operation，并生成 18 个闭合 request/result branch、Python/TypeScript 类型、operation inventory 与阶段 allowlist。该阶段 `stage_allowlists["S05-01"]` 与 `public_router_allowlist` 均为空；未来 operation 不得生成 stub、旧 alias 或固定错误 route。`policy_bundle_validate` 标记 removed-without-alias，由后续 `policy_bundle_self_validate` 与 `policy_bundle_provenance_validate` 替代。

Operation predicate IDs 必须遵循 global error precedence；Python raw parser 在解析阶段拒绝超出 RFC 8785 safe integer 的整数。这些是未发布 Contract 1.0 候选的机读一致性修正，不改变 reader minor、feature 或既有运行向量。

当前 catalog 扩展到 67 个 schema，并包含 10 个向量文件、78 个 artifacts。九份运行向量仍为 395 条（98 accepted / 297 rejected）；第十份 Policy 文件包含 92 条 inventory-only vectors（32/60）并明确 `runnable_operations=[]`。S05-01 test-only oracle 只执行 raw JSON、错误优先级和预算边界基础 case，不把未来语义计为 green。回退本阶段必须整体 revert；不得恢复旧宽 payload、alias 或把 inventory vectors 视为已实现。

当前 Wire source SHA-256 为 `sha256:7e46050973d4555585093a1ee05f871c6e7846a84f2236a4cb71f2e9d302cef9`，catalog identity 为 `sha256:7d11e8fdefab2da06cf0759372387a06754b4d525176285b914a4df80b4c4ee2`，catalog 文件 SHA-256 为 `sha256:507134b3b732a7be1bff80adf9ea9baa9d5019fe630ed2e218d9c448721f7d5a`，OpenAPI SHA-256 为 `sha256:414db7402cee2d8f371b1a110a7e59a3e7d1775a2f67bbc8b3a6569e7dbd07b2`，Policy inventory SHA-256 为 `sha256:cfd476ed049359037f902ee0d29107e233e47585630825164b6dbdcea748882c`。

## S05-02 有界 AST/DataScope 契约：feature 入 catalog 与 result 哨兵

S05-02 同样不迁移已发布数据：`contract_version` 保持 `1.0`，`reader_minor`/`min_reader_minor` 保持 `0`，18-operation registry、digest domain 与历史运行向量语义不变。用户于 2026-12-04 批准两项契约决定：

- **A1（feature 权威）**：`resource-attributes-v1` 正式进入 `catalog.s04.v1.payload.features`。generated `catalog.features` 是 feature 名称的唯一权威；Contract、Python SDK 与 TypeScript SDK 的 `required_features`/`available_features` 校验只读取该列表，不再维护 SDK 私有 feature allowlist 或与 source→feature 推导表取并集。未登记名称在任何 source/type-map/digest 关系工作之前返回 `invalid_request`，`data_scope_compile` 不为未登记 feature 生成计划。
- **A2（result 哨兵）**：`PolicyOperationResult` 根 `oneOf` 新增独立的 `$defs/UnknownResult`。raw 拒绝路径无法可靠确定 operation identity，或 identity 不在 operation inventory 时，结果固定为 `operation="unknown"`、`accepted=false`、`error_code="invalid_request"`、`canonical_hex`/`digest`/`value`/`proof_kind`/`provenance_proof`/`decision` 为 null、`matched_rule_ids=[]`、`suppressed_effects` 恰为五项；该路径不 route、不执行任何语义、零副作用。`unknown` 不出现在 `PolicyOperationRequest`、operation inventory、registry、stage allowlist 或 `removed_operations` 中。它是 result 侧哨兵，不是第 12.1 节"新增 enum 值必须由 reader feature 保护"所指的输入 enum，因此不新增 feature、不升级 minor。operation identity 由三端相同的 raw-prefix 单调单遍扫描确定：取首个顶层 `"operation"` 成员的 string 值；leading UTF-8 BOM、非法 UTF-8、非 string 值或无法按 JSON 语法跳过的前置值均视为不可确定。

同时统一 raw 语法政策：JSON number 按解析后的 IEEE-754 double 判定，有限且 `|v| <= 9007199254740991` 即可接受（`9007199254740991.5` 解析为 `9007199254740992`，必须拒绝），不按 token 是否为整数判断；leading UTF-8 BOM 三端统一以 `invalid_request` 拒绝。

版本：`catalog_version`、`schema_version`、`vector_version` 与 generator `GENERATOR_VERSION` 由 `0.5.0` 推进到 `0.6.0`。10 个 vector 文件嵌入 catalog digest，内容实际变化，因此 `vector_version` 同步递增；SDK 生成器源码不变，其 manifest `generator_version` 保持 `0.5.0`。当前 Wire source SHA-256 为 `f61861277cf5b2030b3d983a3702f453a9459586fcb1773d9fec57d9193dd0a2`，catalog identity 为 `sha256:f3bfa5a643de294a1b8834405248edbdfde174153a90d55c814fc2b543131e02`，catalog 文件 SHA-256 为 `2dfce45cbcffb2fc63c2c05217bc6e4ee6084bc8d3adb121e7962e9ae43e3f3b`，OpenAPI SHA-256 为 `b26f0a42043e40a246e6a627e08dc1c9c6261511c407103efc3e87d4f96fd0f1`，Policy inventory SHA-256 为 `65fd1eced519feacc85ef463a63927766091ca95535aec87fffb02fa2387bc21`（S05-05 的 Wire 修订再次推进这组值，见文末 S05-05 小节）。这组值已包含 FC-ALL-F3/F1 的 Wire 变更：catalog digest 与全部派生制品哈希再次变化，`catalog_version`、`schema_version` 与 `vector_version` 由 `0.6.0` 推进到 `0.7.0`，contract generator `GENERATOR_VERSION` 仍为 `0.6.0`、Python/TypeScript SDK generator 仍为 `0.5.0`（见文末小节）。回退本阶段必须整体 revert S05-02 提交并重新生成全部产物；不得恢复 SDK 私有 feature allowlist、空 operation 结果或 schema 外的 raw 拒绝结果。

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

RegistrationFacts 切片保持 25 条（7 accepted / 18 rejected），并包含在历史回归中。Python wheel、Python sdist 和 npm tarball 的三个隔离消费者应实际执行当前 catalog 的全部可运行向量，包括 S04 的 58 条公共 API 向量；制品级通过数、失败明细和报告哈希以 conformance 日志为准。

## 验证与回退

安装、生成、漂移检查和 Contract 测试：

```bash
uv sync --project contract --frozen
uv run --project contract --frozen foundation-contract generate --source docs/design/foundation/wire-contract.md --output contract/generated --provenance-output contract/provenance/wire-source.json
uv run --project contract --frozen foundation-contract generate --source docs/design/foundation/wire-contract.md --output contract/generated --provenance-output contract/provenance/wire-source.json --check
uv run --project contract --frozen foundation-contract validate --catalog contract/generated/catalog.json --source docs/design/foundation/wire-contract.md --provenance contract/provenance/wire-source.json
uv run --project contract --frozen pytest contract/tests
```

SDK 生成/测试和跨语言 L0 使用根 [README](../../README.md) 与 [CONTRIBUTING](../../CONTRIBUTING.md) 中的完整命令；S04 示例入口为 `sdks/python/examples/context-envelope.py` 和 `sdks/typescript/examples/context-envelope.mjs`。回退本变更时必须整体回退同一原子生成树；不得只还旧字段、部分 schema 或单一语言实现。

## 仍未覆盖

`registration_revision` 的首次分配值、并发和恢复分配规则仍为 **UNCOVERED**。显式 revision 的 schema/golden 只证明语法与摘要，不选择首值 0/1、默认值或生产分配算法，并继续阻断生产注册分配。

ContextEnvelope/AsyncContextRecord 已完成本地真实 JWS 验签，但生产 TrustBundle/bootstrap、当前 workload key/registration 状态、持久 Replay/NonceStore、跨实例原子性、重启与灾备恢复、真实 HTTP/MCP/WebSocket 传输仍未覆盖。完整 Policy/RBAC/DataScope、Trust/Fence/Approval/Grant/Permit、真实 IdP/Foundation/Core/Postgres/Collector、Event/Audit/Usage 全量路径、完整 L2/L3、生产部署与准入、安全、性能、灾备、供应链发布和 GA 均为 **UNCOVERED**。S04 L0 结果不能替代这些证据，也不能外推为 FC-ALL、FS-00、FP-00、Core/SDK GA 或 OP261 完成。

## S05-04：bundle self/provenance typed proof 的消费方式

- 外部 bundle 校验固定拆为两个 operation，旧 `policy_bundle_validate` 已删除且不得以 alias、wrapper、deprecated shim 或 dynamic fallback 回归；其原始 bytes 在三端都返回 `operation="unknown"`、`accepted=false`、`error_code="invalid_request"` 的 result 侧哨兵。回滚 S05-04 也不得让旧名称重新成为 alias。
- 只关心 bundle 内部自洽的读者调用 `policy_bundle_self_validate(raw_bundle)`：成功结果 `proof_kind="SELF_ONLY"`、`provenance_proof=null`、`digest` 等于重算的 `content_digest`、`canonical_hex` 覆盖规范化后的完整 bundle。该结果不证明来源、不声明 reader capability，也不能当作 ALLOW、Grant、Permit 或执行证明；closed request 携带任何 provenance context 字段为 `invalid_request`。
- 需要来源证明的读者调用 `policy_bundle_provenance_validate(raw_context)`，context 必须包含 schema/version 的 bundle、1..3 fragments、1..3 RBAC inputs、精确 `manifest_actions`、`resource_attribute_types`/`resource_attribute_type_map`、`available_features`、`input_windows` 与显式 `effective_now`。成功结果 `proof_kind="PROVENANCE"` 并携带完整 `PolicyProvenanceProof`；`canonical_hex` 覆盖 proof 去 `proof_digest` 的 body，`digest` 等于以 `omni.foundation.policy-provenance-proof.v1` 域重算的 `proof_digest`。消费者必须重算该 digest 并逐字段比较 proof，不得只比较 accepted 或外层 digest。proof 不含 decision/effect/Grant/Permit/execution proof。
- `effective_now` 只属于 `policy_bundle_compile` 与 `policy_bundle_provenance_validate`：缺失为 `invalid_request`；`effective_now &lt; not_before` 或 `effective_now &gt;= valid_until` 为 `snapshot_stale`。双缺陷按 raw duplicate → unknown operation → request schema → required time → aggregate budget → scope → digest → object relation → revision → time 的固定顺序取第一个失败谓词。
- feature 名称以 generated catalog.features 为唯一权威，当前登记 `approval-grant-v1`、`policy-ast-v1`、`policy-rbac-v1`、`resource-attributes-v1` 与 `resource-instance-digest-v1`。S05-03 编译器写入 ROLE_BINDING 规则的 `policy-rbac-v1`/`policy-ast-v1` 已在 catalog 中，携带它们的 fragment/bundle 可以通过 S05-04 的闭合检查：三端为 `ROLE_BINDING` 规则推导 `policy-rbac-v1`，并在 `conditions` 或 `data_scope` 不为 null 时推导 `policy-ast-v1`；编译器与闭合检查现共用同一规则来源推导，从 `conditions` 与 `data_scope.expression` 的 `RESOURCE_ATTRIBUTE`/`RESOURCE_INSTANCE` 推导来源 feature，并与 marker、DataScope `required_features` 合并、去重和排序，因此含条件或 DataScope 来源的 `ROLE_BINDING` 规则也可通过闭合。

## FC-ALL-F3/F1：登记 policy-ast-v1 与 policy-rbac-v1，并对齐数组顺序口径

本次变更仍在未冻结的 Contract 1.0 初始全集内，不迁移已发布数据，也不建立兼容层。用户于 2026-12-06 批准两项契约决定：Wire 机器块 `catalog.s04.v1` 的 `features` 登记 `policy-ast-v1` 与 `policy-rbac-v1`（FC-ALL-F3），并以机器块/generated schema 为准对齐 Wire prose 的数组顺序标记（FC-ALL-F1）。feature 集按字母序为 `approval-grant-v1`、`policy-ast-v1`、`policy-rbac-v1`、`resource-attributes-v1`、`resource-instance-digest-v1`。`contract_version` 保持 `1.0`，`min_reader_minor`/catalog `reader_minor` 保持 `0`，18-operation registry 与 S05-04 的 14 个 callable operation 不变；`catalog_version`、`schema_version` 与 `vector_version` 由 `0.6.0` 推进到 `0.7.0`（contract generator `GENERATOR_VERSION` 仍为 `0.6.0`，Python/TypeScript SDK generator 仍为 `0.5.0`）。该决定的前提仍是不存在真实已发布的 Contract 1.0 数据、GA 消费者、Release 或 tag；一旦发现，必须停止受影响路径并重新进行兼容决策，不得用私有 feature allowlist 或兼容读取层掩盖差异。

对消费者的影响：

- 携带 `ROLE_BINDING` 规则的 fragment/bundle 现在可以通过 S05-04 的 feature 闭合检查。自 OP451 完成起，三端的闭合推导与 S05-03 编译器写入 `required_features` 的逻辑共用同一来源 feature 推导并逐项一致：`ROLE_BINDING` 规则推导出 `policy-rbac-v1`，`conditions` 或 `data_scope` 不为 null 时再加入 `policy-ast-v1`；DataScope 自身的 `required_features`、表达式实际使用的 feature 与 `APPROVAL_REQUIRED` 的 `approval-grant-v1` 继续按既有规则推导。`required_features` 必须与该集合精确相等。
- `DIRECT` 规则的推导集合不变：它不推导 `policy-rbac-v1`/`policy-ast-v1`，声明其中任一项即破坏闭合。未登记名称仍在任何语义求值之前以 `invalid_request` 拒绝。
- catalog digest 与全部派生制品（catalog 文件、OpenAPI、10 个向量文件、Python/TypeScript generated 类型与 schema 副本）的哈希已变化；向量文件的变化来自嵌入的 catalog digest 与 `vector_version`，冻结向量 expected 的语义除 `policy.bundle.reject-resource-types-unknown`（经用户裁决由 `integrity_error` 更新为 `invalid_request`）外不变。消费者必须从同一 Wire 源重新生成并重新绑定这些哈希，不得沿用旧 catalog digest 或手工改写生成物。当前 Wire source SHA-256 为 `f61861277cf5b2030b3d983a3702f453a9459586fcb1773d9fec57d9193dd0a2`，catalog identity 为 `sha256:f3bfa5a643de294a1b8834405248edbdfde174153a90d55c814fc2b543131e02`，catalog 文件 SHA-256 为 `2dfce45cbcffb2fc63c2c05217bc6e4ee6084bc8d3adb121e7962e9ae43e3f3b`，OpenAPI SHA-256 为 `b26f0a42043e40a246e6a627e08dc1c9c6261511c407103efc3e87d4f96fd0f1`，Policy inventory SHA-256 为 `65fd1eced519feacc85ef463a63927766091ca95535aec87fffb02fa2387bc21`（S05-05 再次推进这组值，见文末 S05-05 小节）。
- S05-04 产品 oracle 中 14 条此前以 DIRECT 规则请求“接管”冻结向量 id 的 case 已回退为真实冻结向量：原地改写 `conformance/policy/oracle/fixture-index.json` 中对应的 14 个 `<case_id>.public` fixture 为冻结 input 的公共 request 形式（`policy_bundle_compile` 请求补固定且位于窗口内的 `effective_now=2026-11-25T12:00:00.000Z`），19 个引用 case 的 `input_sha256` 与 expected 改回冻结 golden，fixture id、fixture 计数（511）与 case↔fixture 共享关系不变，未新增或删除 fixture；`policy.bundle.reject-resource-types-unknown` 的 golden 经用户裁决由 `integrity_error` 更新为 `invalid_request`；`policy.bundle.reject-unknown-feature` 仍携带 `future-unsafe-v1` 并以 `invalid_request` 拒绝。
- Wire prose 对 `PolicyRule` 的 `module_ids`、`actions`、`resource_types`、`required_features` 与 `RolePermission` 的 `actions`、`resource_types` 补充“无序且唯一，重复值拒绝”标记，与机器块的 `x-unordered: true` 及 generated schema 的 `uniqueItems=true` 一致；test-only 的 `conformance/policy/semantic_oracle/array-order.json` 把这 6 个数组登记为 `UNORDERED_SORT`（有序 10 → 4、无序 16 → 22），其中 `policy_rule.module_ids` 与 `policy_rule.required_features` 为 `unique=true` 与 `SORT_AND_REJECT_DUPLICATE_VALUES`（不再去重后接受；test-only normalizer 抛出 `OracleError(code="invalid_request")`，message 含 `duplicate_array_value`），并重新绑定最终 Wire sha 与 `coverage.inventory_sha256`；semantic oracle 的 3 个 accepted golden、`matrix.json` 的 `cases.sha256` 与 `runner.FROZEN_MATRIX_SHA256` 随之重算。三端产品实现本来就对这些数组排序，并在公共入口经 generated schema 以 `invalid_request` 拒绝重复，三端不返回 `duplicate_array_value` 错误码，产品行为没有变化；声明顺序不影响 digest 是唯一口径。

回滚方式：整体 revert 对应 PR，并从同一 Wire 源重新生成全部产物；不得只还原 catalog digest、部分 schema 或单一语言实现，也不得恢复 SDK 私有 feature allowlist。

## S05-05：授权、委托、决策与 Head 四个 operation

本次变更仍在未冻结的 Contract 1.0 初始全集内，不迁移已发布数据，也不建立兼容层。Wire 的授权相关机器块被修订：`schema.authorization-scope.v1` 的 `data_scope` 与 `data_scope_digest` 允许 null；policy head validate 的 `checkpoint` 允许设计向量中的结构化对象；policy decision 的 `environment.org_unit`、`actor.org_unit_ids` 与 `tenant=null` 被允许，`resource_attribute` 不在 schema 层强制必填，并新增可选的 `authorization_baseline`；delegation 新增可选的 `not_before` 与 `expires_at`。catalog、OpenAPI、向量与 Python/TypeScript generated 输出全部由三个生成器重新生成。`contract_version` 保持 `1.0`，`min_reader_minor`/catalog `reader_minor` 保持 `0`；`catalog_version`、`schema_version` 与 `vector_version` 由 `0.7.0` 推进到 `0.8.0`（contract generator `GENERATOR_VERSION` 仍为 `0.6.0`，Python/TypeScript SDK generator 仍为 `0.5.0`）。当前 Wire source SHA-256 为 `f61861277cf5b2030b3d983a3702f453a9459586fcb1773d9fec57d9193dd0a2`，catalog identity 为 `sha256:f3bfa5a643de294a1b8834405248edbdfde174153a90d55c814fc2b543131e02`，catalog 文件 SHA-256 为 `2dfce45cbcffb2fc63c2c05217bc6e4ee6084bc8d3adb121e7962e9ae43e3f3b`，OpenAPI SHA-256 为 `b26f0a42043e40a246e6a627e08dc1c9c6261511c407103efc3e87d4f96fd0f1`，Policy inventory SHA-256 为 `65fd1eced519feacc85ef463a63927766091ca95535aec87fffb02fa2387bc21`。消费者必须从同一 Wire 源重新生成并重新绑定这些哈希，不得沿用旧 catalog digest 或手工改写生成物。

对消费者的影响：

- 累计可路由 operation 由 14 项变为 18 项；`stage_allowlists["S05-05"]` 与三端在该阶段的 callable dispatcher allowlist 都精确等于这 18 项，`future_operation_count=0`。Wire 机器块 registry 的 `current_stage` 仍为 `S05-01`，`public_router_allowlist` 仍为空，不得将该字段解释为阶段内的 callable 集合；不存在第 19 个路由、alias、stub 或兼容层，旧 `policy_bundle_validate` 与 `run_policy_operation` 仍无 route。
- `authorization_data_scope_validate` 与既有 ContextEnvelope 同类输入的错误码差异是新 operation 的 registry 语义（跨对象关系失败为 rank 6 `integrity_error`、授权扩大为 rank 11 `forbidden`），不是兼容层；既有 `attenuate_authorization_scope` 不修改。
- 求值预算超限的口径是 D3-B：立即停止继续求值、不返回部分 ALLOW，但必须以超限前已收集的匹配完成 rank 11 判定；Wire §7.3「运行期任何超限立即 `DENY`，不能截断表达式、跳过规则或返回部分结果」的解释边界是不产生部分 ALLOW、不为给出 allow 而截断表达式，rank 11 使用已收集匹配不属于「跳过规则以返回部分结果」。
- oracle 的 `injected_runtime_fault` 注入点位于 rank 11 求值之后，fault 可以是结构化对象以表达「扩大结果」；TypeScript 的 rank-11 注入点位于 `sdks/typescript/src/policy.ts` 的 `createPolicyOperationDispatcher` 且不从 `index.ts` 导出，既有字符串 fault 仍走不进入发布包的 `sdks/typescript/src/test-only-policy-fault.ts`。
- `delegation_constraints_validate` 的属性引用比较范围钉死为四个参与表达式的引用名并集；`policy_head_validate` 的 work units 只计 `value`、`previous` 与 `checkpoint` 的依赖边，不单独计入 bundle 的依赖边。
- 产品 oracle 累计执行 314 条 stage-owned case，fixture 索引 534 条并由 schema 钉 `minItems=maxItems=534`，预算 case 仍为 16 条；既有 14 个已实现 operation 的向量、错误优先级、错误码与 closed result shape 不变。

回滚方式：整体 revert 对应 PR，并从同一 Wire 源重新生成全部产物；不得只还原 catalog digest、部分 schema 或单一语言实现。

## S05-06：最终闭合门禁（无机器契约变更）

本次变更不修订 Wire 机器块，不迁移已发布数据，也不建立兼容层，因此没有需要迁移的机器契约：schema、catalog、OpenAPI、向量与 Python/TypeScript generated 输出逐字节不变，`contract_version` 仍为 `1.0`，`min_reader_minor`/catalog `reader_minor` 仍为 `0`，`catalog_version`、`schema_version` 与 `vector_version` 仍为 `0.8.0`，Wire source SHA-256 仍为 `f61861277cf5b2030b3d983a3702f453a9459586fcb1773d9fec57d9193dd0a2`，catalog identity 仍为 `sha256:f3bfa5a643de294a1b8834405248edbdfde174153a90d55c814fc2b543131e02`。消费者无需重新生成任何产物，也无需重新绑定任何哈希。

对消费者的影响：

- 累计可路由 operation 仍为 18 项；`stage_allowlists["S05-06"]`、三端 callable dispatcher 与 conformance manifest 的 `callable_allowlist` 都精确等于同一组十八项，`future_operation_count=0`。Wire 机器块 registry 的 `current_stage` 仍为 `S05-01`，`public_router_allowlist` 仍为空，不参与这 18 项派生；不新增 operation、不新增 alias、不新增 stub，也不引入第 19 个路由。
- 三端 `CURRENT_STAGE` 从 `S05-05` 推进到 `S05-06`。由于 S05-05 与 S05-06 的 allowlist 是同一组十八项，三端的路由集合、结果、错误优先级与错误码均不变；这是阶段标签推进，不是行为变更。
- product oracle 的阶段映射与 `case-manifest.json` 的 `stage` 推进到 `S05-06`。S05-06 拥有 0 条新 case，复用并原样重跑前序阶段累计 314 条 stage-owned case、131 条 reference-evaluated case、16 条 budget case 与 534 条 fixture；fixture 索引与 `fixture-index.schema.json` 的 `minItems=maxItems=534` 不变。
- 发布制品的覆盖口径扩大：`conformance/isolation.py` 的制品级 oracle 让隔离安装后的 Python wheel、Python sdist 与 TS tarball 各自执行同一批 296 条公开请求 case 并与 case 预期逐条比对；其余 18 条依赖 harness 注入控制的 case 仍只由源码级 oracle 覆盖并被显式登记。
- CI 的 conformance job 显式执行 `bash conformance/check-isolation.sh --policy-stage S05-06`；该显式 stage 命令同时由 CONTRIBUTING 与 `scripts/check_workflow.py` 冻结，避免依赖脚本默认值。`conformance/check-isolation.sh` 接受显式 `--policy-stage`，先以该 stage 运行制品级隔离 oracle，再以 `exec bash conformance/run-policy-oracle.sh --stage "$policy_stage"` 执行同一 S05-06 policy oracle，S05-06 policy oracle 因此仍在该 conformance job 内执行。

回滚方式：整体 revert 对应 PR；由于机器契约未变，回滚不需要重新生成任何产物。

## S06 Trust / Identity / Registration / Snapshot 初始全集补齐

S06 继续在未冻结的 Contract 1.0 初始全集中补齐，不迁移已发布数据，也不建立兼容读取层、默认值或下线别名。新增 17 个闭合对象：`TrustBundle`、`TrustRoot`、`RootRotationProof`、`SigningKey`、`IssuerTrust`、`BootstrapTrustPin`、`BootstrapRequest`、`BootstrapResponse`、`IdentitySnapshot`（含七类身份记录的 `$defs`）、`Revocation`、`RevocationPage`、`RegistrationSnapshot`、`RegistrationStateRecord`、`SnapshotHead`、`SnapshotContent`、`AttestationRequest`、`PolicyAttestation`；新增语言中立向量文件 `vectors/snapshot.json`（94 条：21 accepted / 73 rejected，`test_only: true`、`production_trust_bundle: UNCOVERED`）。

版本与兼容：`contract_version` 保持 `1.0`，`min_reader_minor`/`reader_minor` 保持 `0`，feature 集不变；`catalog_version`/`schema_version`/`vector_version` 本片保持 `0.8.0`（catalog 块位于 S06 写集之外，是否推进版本由规范 owner/T05 统一决定），catalog identity 与目录文件摘要因新增 18 个制品而更新为 `sha256:74c5b206ed74dfe95abee5bc2224626c2c5afe60207ed1fa623bed20fd64e597` / `b4da39fb0933ce9af73ea4ab7b0109e84994607b715153bb83d310f54c7ab81b`，并合法传递到既有 schema/向量制品的 `x-catalog-digest` 与 `catalog_digest` 字段（语义字节不变）。新增对象的 digest domain 全部沿用 Wire 1.3 已分配表；`omni.foundation.org-unit-record.v1` 已在 Wire 1.3 权威域表正式登记，仅用于 `identity_org_unit_match` 对匹配到的完整 `OrgUnitRecord` 计算摘要，不作为线对象自身 digest，也不得替换其他对象域。

对消费者的影响：

- 新增 16 个 snapshot operation 的公共 API 与 L0 探针（`execute_snapshot_operation`、`validate_trust_bundle`/`validateTrustBundle` 等，Python 与 TypeScript 同名对齐）；既有 Policy、Manifest、身份与 Context 公共入口不变。
- 既有 70 条历史字节级向量与 T01 的 170 条历史集合保持不变；S06 向量以独立 source `vectors.snapshot.v1` 执行，总运行向量 395 → 489（119 accepted / 370 rejected）。
- Wire 追加 6.2–6.6 机器块使 Wire source SHA-256 变为 `07495ae3acca5258f38ff1075e3a708f38092ff0177d84a8778b61c07590e948`，S05 数组顺序复核锚点（`array-order.json` 的 source sha/baseline commit/受影响 source_refs 行号/库存摘要、复核快照行号、设计矩阵 `source_lines` 与相关测试常量）随之同源重锚；S05-06 policy oracle 314 条 stage-owned case 语义与预期不变。
- `conformance/README.md`、Contract/Python/TypeScript README、根 README、CHANGELOG 与本文在同一 PR 内同步；`sdks/python/pyproject.toml` 的 sdist include 清单补入 `snapshot.py`，npm tarball 清单补入 `dist/snapshot.js` 与 `dist/snapshot.d.ts`。

复核返修（B-01/B-03/I-01）：三端补齐 snapshot_load 的外部 TrustBundle 同源校验、attestation head/PolicyBundle/Manifest descriptor 校验、revocation_validate 的 CONTENT JWS 验签，以及 apply_revocation_page 跨最高位置的 digest 冲突检查；S06 向量由 83 条增至 90 条（19 accepted / 71 rejected），总运行向量由 478 条增至 485 条（117 accepted / 368 rejected）。该轮未修改当时待裁决的 B-02 与 I-02；二者随后已按用户决定 A/A 完成返修。

用户决定 A/A（B-02/I-02）：`RevocationPage.from_cursor` 统一为 inclusive start（首条返回 entry 自身 cursor；genesis 页从 sequence 1 开始；首条 `previous_cursor` 按序列规则为 null 或前一条 cursor；空页 `next_cursor=from_cursor`）；Wire 1.3 权威域表正式登记 `omni.foundation.org-unit-record.v1`，仅用于 `identity_org_unit_match` 对匹配到的完整 `OrgUnitRecord` 计算摘要，不作为线对象自身 digest，也不得替换其他对象域。schema 描述、4 条新增分页向量（S06 94 条：21 accepted / 73 rejected；总运行 489 条：119/370）、三端测试与受影响文档同步更新；`contract_version`、reader minor、catalog 版本与兼容策略不变。

e48 复核与 I05 固定窗口：三端修复持久化 revocation cursor 回退接受、root proof 新根 revision 未绑定、0 陈旧预算错误码分歧、畸形 SnapshotContent 异常泄漏、PolicyScope 语义不一致接受，以及公开文档失真。用户决定 A 将 Revocation 的有效时间固定为 `effective_at <= recorded_at + 5000ms`；恰为 5000ms 接受，5001ms 返回 `integrity_error`，该值写入 Wire 6.5 且不是调用方参数。新增 4 条由 L0 自动执行的真实重签边界向量后，S06 为 98 条（24 accepted / 74 rejected），总运行向量 493 条（122 accepted / 371 rejected）；schema/catalog/OpenAPI 与 Python/TypeScript `_generated` 均由生成器更新，当前 Wire SHA-256 为 `4efe33396aad8e464d717f9cce457af12a474773e5e27e83650bf44bf781c03a`、catalog identity 为 `sha256:894b05740ea8909f678c3f7aec6730668ce534cae2159642361d4f0ac4dbacc9`、catalog 文件 SHA-256 为 `3c6966c4be864b0b5f39933b5dcf7e1170dd80fb3f61e94ea240d57c611d7f10`、OpenAPI SHA-256 为 `9d13c55390396bc00e501f2725c3ab3ac795739ccacf1b5911ff797ea45417c2`。`contract_version`、catalog/schema/vector 版本与 reader minor 不变；不存在旧字段、旧错误码或旧 scope 的兼容读取层。

e50 返修（B01/I01–I04/M01–M02）：三端将 `persisted_state` 的真实接口升级为精确八字段，并要求 `(highest_revocation_cursor, highest_revocation_digest)` 为 null/null 或有效 cursor/digest；暖启动将持久化的最高 digest 传入撤销连续性与幂等检查，同序号不同 digest 返回 `integrity_error`，同 digest 幂等，不保留七字段兼容读取。同时要求 RegistrationSnapshot 的当前 API MANIFEST/WORKLOAD 必须 ACTIVE，OrgUnit 选择器绑定 IdentitySnapshot scope tenant，同一 `snapshot_id` 不得绑定不同内容或 SnapshotHead 字节，RegistrationSnapshot 与 RevocationPage 按主体身份、revision、digest 与当前状态交叉校验。当前 Wire SHA-256 为 `14afc4661034037d5fcf6de857d58a097ab573e43632b7978645d31b1b11df92`，catalog identity 为 `sha256:fd4bfc4080865aec3483ac8144b461e3aff821047f72755b43e1234ee3010bb9`，catalog 文件 SHA-256 为 `6ca7ab1f2f425b14e9b9ea74a29347acebf08d7e77b2f209a64adb74fdac559f`，OpenAPI SHA-256 为 `42ab58e8cd857834eff149733ec3235825ca17a7bbc5652300c4330610f62944`；`contract_version`、catalog/schema/vector 版本、reader minor、运行向量与 schema 集合不变。

e51 复核返修（B01/I01–I02/M01–M04）：这是对现有 S06 冻结实现的严格化，不改变 Wire、schema 或任何生成物。三端 RegistrationSnapshot 现在同时核对内嵌 `descriptor.descriptor_digest`、entry `subject_digest` 与六字段重算摘要，要求 WORKLOAD `workload_id` 与请求/entry 一致且 `manifest_digest` 属于当前覆盖的 Manifest 集合；`revocation_page_apply` 对 `highest_cursor`/`highest_digest` 执行成对语义并稳定拒绝缺失或非法 digest，公开 dispatcher 不再用 null 默认值掩盖缺字段。三个隔离安装制品各自执行全部 98 条 snapshot 向量并记录 24 accepted / 74 rejected / 0 mismatch，任何摘要计数或消费者结果漂移均以 `snapshot_consumer_mismatch` 失败。无数据迁移、无兼容读取层，消费者无需重新生成产物；S07/S08/T05 范围及真实 bootstrap、fresh 在线 attestation、生产 KMS 仍为 UNCOVERED。

e52 复核返修（I01/I02/M01）：`RegistrationSnapshot.entries` 的 schema 以 `subject_type` 条件绑定 `descriptor` 变体，禁止 MANIFEST 携带 WorkloadRegistrationDescriptor 等错配；该规则属于既有初始全集语义的严格化，`contract_version` 与 reader minor 不变。三端在 schema 前识别合法但错配的变体并稳定返回 `integrity_error`，完整 load 与公开 snapshot_load 不再泄漏原始异常。隔离制品的 296 条无控制 Policy case 保持原请求与预期，在冻结 0ms 时钟下各运行两次并核对结果 SHA-256；独立推进 1000ms 的控制使用同一未改公共请求，必须仍被生产 deadline 返回 `invalid_request`，失败记录 artifact/case_id/expected/actual。conformance 当前计数修正为不再重复列出已包含在历史 170 条中的 T01 25 条，真实总数保持 493=122/371。Wire source SHA-256 为 `cfa1a2848c58d5b32622f3ce87bb938befb8941c58e745969e0f9c05a9ac30f8`，catalog identity 为 `sha256:347219a1bebe35aeef629869a6951c059d012d730a24772b9f69d7764591bc60`，catalog 文件 SHA-256 为 `fd3daffe3a860f2296bebd053b930e63652874bd025f992d31a4fbbb26c6f5`，OpenAPI SHA-256 为 `f0983b079e970b98d1d1ce549655a62557ae85789b20a93961e672b1f1aa07f0`；全部生成物由仓库生成器更新，无数据迁移与兼容读取层。

回滚方式：整体 revert 本 PR，并从同一 Wire 源重新生成全部产物（`foundation-contract generate`、`foundation-sdk-generate --catalog …`、`npm run generate --prefix sdks/typescript`）；不得只还旧 catalog digest、部分 schema 或单一语言实现，也不得删除既有断言或向量。

仍未覆盖：真实 bootstrap 服务与 fresh 在线 attestation、生产 KMS 与 root 保护、真实 TrustBundle 发布、Fence（S07）、HTTP/Event/Audit/Usage/Compatibility（S08）、PolicyBundle 语义（S05 拥有）、workload descriptor JWS 验签（S01 拥有）、生产 NonceStore/ReplayStore 持久化、完整 L2/L3 与 GA。S06 的 test-only 向量与示例不得作为生产 TrustBundle、bootstrap pin 或 KMS 证据。

## S07 Fence / Approval / Permit 补齐

S07 在 Contract 1.0 初始全集中补齐 17 个闭合对象，不迁移已发布数据，也不建立兼容读取层。Wire 第 8/9 章新增 FenceRequest/Source/Observed/Response/Attestation/Evidence、ApprovalOperation/Case/Decision/Grant、ExecutionPermitRequest/Permit/Response/DiscoveryResponse、PermitIssueRecord/PermitConsumption 与 ApprovalCallback；`PermitIssueRecord` 仅保存同事务幂等定位键与原件引用，不是授权票证。

三端新增参考状态机与 46 条独立向量，固定以下边界：Application scope 从签名目标 scope 派生且不改写目标输入；Case 键为 `(tenant_id,caller_id,APPROVAL_CASE_CREATE,idempotency_key)`；申请人换 session/delegation 仍是自批；Permit 逻辑摘要排除 nonce、request_id、grant_digest 与 fence proof，丢响应恢复不二次消费 Grant；discover 只读；签发、恢复和发送复核当前 fence、Grant 状态与时间窗、Permit 有效期与撤销；消费从 REGISTERED 到 SEND_STARTED 只允许一次 owner CAS；`record_permit_outcome` 要求显式 `owner_id`，仅同一 owner 可在幂等 provider 上做最多三次发送尝试；每次 attempt 都在计数前按 `effective_now` 重验 Permit、Grant、fence 与原 deadline/撤销边界，attempt 不写 `outcome_recorded_at`，非幂等重试、第二 owner、失效授权与终态后调用均零副作用拒绝；恢复和发送在相同 fence epoch 必须匹配原 `fence_state_digest`，仅允许契约明确的更高 epoch。撤销保留历史并要求对账。

兼容性：`contract_version=1.0`、reader minor 0 与既有 feature 集保持不变。当前 catalog identity 为 `sha256:897cba5c9249d4a4b5c5bc08fb149c2d789aea29346139d3e926884e1db46973`，catalog 文件 SHA-256 为 `23b20a4248b64ac56d1a631455bab93875b4f8abb092e3659e8c0ea0afddc6d0`，Wire SHA-256 为 `b6efc6c2bfd080f983f25b8f681a41005e48cd2c897a93e10ae146e0376c3959`，OpenAPI SHA-256 为 `16cd1924027796a0e6e5ca2d8cc466fbc9159b7b92e4ea3979a01f2087f0123a`。消费者必须从完整目标 scope、完整 ApprovalOperation 与明确绑定的 Grant/Permit 迁移，不得读取旧 `.local-run` 状态或接受派生 scope/自报 `scope_digest` 作为执行凭证。

回滚方式：整体回退对应任务提交并从同一 Wire 源重新生成 Contract catalog、Python `_generated` 与 TypeScript `_generated`；不得只回退单一语言、删弱向量或保留半生成 schema。

仍未覆盖：真实 Fence primary 与持久事务、Flowable/回调来源、生产签名 key/KMS、provider 幂等合同、业务 outbox/消费存储、真实 fresh/排查服务、完整 L2/L3 与生产 GA。S07 的 test-only 参考向量不得作为生产授权或互操作证据。

## S08 compatibility surface

Contract 1.0 mechanically includes the Chapter 10 HTTP/Event/Audit/Usage objects and the complete OpenAPI surface. The reader minimum remains 0; required_features may use only feature names registered in generated catalog.features; no S08 feature names are registered by this slice, and an old reader must reject any feature it does not declare. Rolling upgrades keep the fixed expand -> control-plane -> SDK -> business Manifest -> migration -> contract order. Revoked keys, advanced fences, consumed Grants and committed audit history cannot be rolled back or revived by compatibility handling.

## FC-ALL-CONTRACT-WHEEL-SDIST-PACKAGING：安装制品资源定位

本次变更不修改 Wire、JSON Schema、catalog、向量、Python/TypeScript SDK 或公共 API 语义，不迁移数据，也不新增兼容层。`foundation-contract` 的 wheel 现在由构建配置把唯一受版本控制的 `contract/generated` 映射为包内 `foundation_contract/generated`；sdist 保留 `generated/` 源树，从 sdist 正常构建的 wheel 携带相同资源。源码 checkout 与安装包使用明确分离的资源解析路径，安装后的五个消费模块从包资源读取 catalog/schema，不再依赖 cwd、仓库目录或 `PYTHONPATH`。

消费者无需更改导入或调用方式。验证方式为构建并审计真实 wheel/sdist、从 sdist 构建 wheel，再把 wheel 与 sdist 正常安装到仓库外的独立环境，验证默认资源解析和 `execute_policy_operation` 公共入口；不得用提取 sdist 源码、editable 安装或人为 `PYTHONPATH` 代替。回滚时整体 revert 对应 PR，无需重新生成 Wire 制品；回滚会让安装后的 Contract 制品重新失去 generated 资源，因此必须同时停止使用或替换受影响制品。
