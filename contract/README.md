# Foundation Contract

本包从 `docs/design/foundation/wire-contract.md` 的 `foundation-contract` 机器块生成闭合 JSON Schema 2020-12、OpenAPI 3.1 components/paths、catalog 和语言中立向量。当前交付是 Foundation FC/FS-00 的 S05 Policy/RBAC/AST/DataScope 领域纵切，并保留 S04 Context、S03 身份、S02 Manifest 与 T01 RegistrationFacts 全部行为；它不是真实 Policy 服务、Foundation Core、生产许可或 SDK GA。

当前 source binding：Wire `sha256:30659f2210756f223f2e4a8bbb364ed0de42eecf93b16916fefc79bd11c10de1`；catalog identity `sha256:968b973b5018dae944a52b21c8229d818345ebe023d4ad7e259471128a73461d`；catalog 文件 `sha256:e3c031a35c1de5fb690c815c68e56fed87a29cae2a58e436068ab8695d48b2e5`；OpenAPI `sha256:0f5212d1d9d016ded2155857a4705c253ff8d2bb2409d436f492fe8cf82d256a`；Policy vectors `sha256:b0b2a3689759c341dfab4fba1a3e479a281318ec667a2ce227c3dcab35e9285e`。

## 安装与生成

在仓库根目录执行：

```bash
uv sync --project contract --frozen
uv run --project contract --frozen foundation-contract generate \
  --source docs/design/foundation/wire-contract.md \
  --output contract/generated
uv run --project contract --frozen foundation-contract generate \
  --source docs/design/foundation/wire-contract.md \
  --output contract/generated \
  --check
uv run --project contract --frozen foundation-contract validate \
  --catalog contract/generated/catalog.json
uv run --project contract --frozen pytest contract/tests
```

Wire Markdown 机器块是唯一机器输入。生成器维护 Wire 中 `BEGIN/END GENERATED: foundation-contract` 标记之间的片段；`--check` 只检测 source、生成片段、制品 hash、缺漏和额外文件，不写回。禁止手改 `contract/generated` 或生成片段绕过生成器。`schema://Name#/fragment` 是 Wire 构造块内的机械引用；生成器把引用定义合并到消费 schema 的本地 `$defs`，生成物不残留该自定义引用，所有独立 JSON Schema 的 `#/$defs/...` 都可在其自身 canonical absolute `$id` 下解析。OpenAPI component 副本移除 `$id`，递归引用机械改写为 `#/components/schemas/<name>/$defs/...`，由文档根解析；全部 components 必须通过 Draft 2020-12 metaschema 和 OpenAPI 校验，不得含非空 fragment `$id`。

## S05 对象与 schema

当前 catalog 为 63 份 JSON Schema（61 个顶层 object）、10 个向量文件、74 个 artifacts（连同 catalog 共 75 个生成 JSON 文件）。S05 在 T01/S02/S03/S04 基线上新增：

- PolicyScope、PolicyBundle、PolicyDependency、PolicyFragment、PolicyRule、PolicyHead；
- RoleDefinition、RolePermission、RoleBinding；
- PolicyExpr、DataScope；
- PolicySource、PolicyComposition、PolicyRBACInput/PolicyRBACInputs 摘要对象；
- PolicyCompileInput。

S04 继续提供：

- ContextEnvelope、AuthorizationScope、ResourceFacts、ActionInvocation；
- RequestBinding、SemanticHeaders、HTTPBody；
- ReplayRecord、NonceRecord、AsyncContextRecord；
- FieldProjection 与 S03 ActorContext 直接复用。

既有 S03 身份与 S02 对象保持：

- Manifest、ManifestSet；
- WorkloadDescriptor、EnvironmentBinding、ReconciliationDescriptor；
- ResourceDescriptor、ResourceAttribute；
- ActionDescriptor、EffectiveActionDescriptor；
- ApiDescriptor、ApiOperation、SdkRequirement；
- HookDescriptor、MicrofrontendDescriptor、MicrofrontendCSP；
- EventDescriptor、DataSchema、EventSchema、UsageMeterDescriptor；
- NamespaceOwnership、ApprovalRequestOperation；
- CommonTypes 与既有 Problem。

具体文件见 `contract/generated/json-schema/`。所有核心对象使用 `additionalProperties:false`；扩展和事件属性映射只在具备 `propertyNames`、尺寸上限和闭合值 schema 时声明为 bounded map。S02 只在调用方提供权威 ownership facts 时检查对应 namespace 所有权；S03 不假设存在注册事实源。

S03 身份 extensions 与 S04 Context 对象的 extensions 只检查 namespace 语法、bounded JSON 和凭证材料拒绝；本片没有 namespace 注册事实源，因此 registered namespace enforcement 明确为 UNCOVERED。ContextEnvelope 与 AsyncContextRecord 的闭合 schema 明确拒绝 `scope_digest`、顶层重复身份字段和原始凭证。S05 对象保持闭合，`PolicyExpr` 只允许 Wire 白名单算子和来源，`DataScope` 只允许受限子集和显式字段映射。

OpenAPI 继续包含既有最小路径：Manifest 提交、Manifest revision 读取、Workload registration 提交和 RegistrationFacts 状态读取。S05 Policy、S04 Context 与 S03 身份对象均作为标准 OpenAPI components 发布，没有虚构 Policy/Identity/Context HTTP 路径；第 10 章其余路径、真实 Policy 服务、审批 Case/Grant/Permit 端点和真实 HTTP handler 仍由后续切片实现。

## 可调用 API

`foundation_contract.manifest` 提供纯函数：

- `validate_manifest(value, registered_extension_namespaces=..., namespace_ownerships=..., effective_now=...)`：校验闭合结构、reader feature 兼容、固定 UTC 时间、module namespace、引用、内置 action 最低风险、category/freshness/idempotency、Hook/审批路径、EventSchema、CSP、扩展、JWS protected header 与 namespace 所有权；提供 ownership 时，resource/action/meter 和 `module_namespace` 都必须由 owner 为当前 publisher 的有效记录覆盖。
- `manifest_digest(value)`：按 `omni.foundation.manifest.v1` 对去除 `manifest_digest`/`signatures` 的 body 计算摘要。
- `check_manifest_submission(candidate, existing)`：先扫描全部同 revision 冲突，再判断幂等；同 revision 同 digest 返回 `IDEMPOTENT`，同 revision 不同 digest 或低于该 module 最大 revision 抛出 `revision_conflict`。
- `validate_manifest_set(value)`：对成员去重、排序并返回确定性 canonical bytes/digest；同 revision 不同 digest 抛出 `revision_conflict`。
- `validate_effective_action(value, manifest=..., policy_approval_required=..., hook_approval_required=..., approval_request_effective=...)`：强制 effective risk 不降低、Hook/策略审批要求提升到 `CRITICAL_APPROVAL`，并校验独立申请 action、模板、OA capability 和字段投影。
- `effective_action_digest(value)`：对去除自身 `action_descriptor_digest` 的完整 effective descriptor 计算摘要；不得用原始 ActionDescriptor 摘要代替。
- `derive_approval_request(...)`：按固定 domain 派生 ApprovalRequest operation digest 与完整 ApprovalOperation payload digest；目标 projection `null` 表示未限制，`{fields:[]}` 只允许空申请投影，非空目标要求申请为其子集。
- `validate_urn(kind, value)`：校验 resource/action/capability/meter URN 的严格小写 ASCII 字节、512 字节上限、1..63 段、resource-name 八层上限，以及 `tenant-` 加 tenant-id 的首段总长不超过 63 字节。
- `validate_namespace_ownership(...)`：候选 `kind` 支持 resource/action/capability/meter 以及 `namespace`；裸 namespace 不做 URN 补全。统一校验 owner/allowed-prefix 段边界、GLOBAL/TENANT、tenant 隔离、到期和 delegation revision；Manifest 还校验 owner publisher 与 publisher 一致。

`foundation_contract.identity_context` 提供身份领域纯函数：

- `principal_context_material(value)` / `principal_context_digest(value)`：按 schema 校验完整 PrincipalContext，对无序唯一 `org_unit_ids` 规范化后计算 bytes/digest；同一 principal 的 session、delegation 与角色变化不进入该 digest。
- `execution_context_material(value)` / `execution_context_digest(value)`：对完整 ExecutionContext（含 `session`、`delegation`、`assertion_reference`、identity revision/epoch 与 extensions）计算 digest；不允许挑字段子集或写入自身 digest。
- `external_subject_material(value)` / `external_subject_digest(value)`：仅对 `{issuer,subject}` 计算，不接收或保存 token、cookie、bearer 等原始凭证。
- `field_projection_material(value)` / `field_projection_digest(value)`：对无序唯一 `{fields}` 计算；空数组表示 no fields。字段名限制为 `^(?!.*[\r\n])[a-z][a-z0-9_]{0,63}$`，最多 256 项，DelegationGrant 必须与投影同时绑定 digest。
- `sign_actor_assertion(...)` / `actor_assertion_material(...)` / `verify_actor_assertion(...)`：测试签名与验签入口；JWS 只复用通用 JCS/Ed25519 helper。验签先闭合 schema、精确 audience/时间窗与单签名约束，再绑定原始 canonical body，并由实际验签 key 生成 RFC 7638 thumbprint 与唯一 ActorAssertionReference；随后构造完整 ExecutionContext/ActorContext。
- `validate_actor_context(value)`：重算 principal/execution digest，并拒绝 END_USER 缺 session、CALLER_ONLY 携带 user/session/delegation 等条件组错误。
- `sign_delegation_grant(...)` / `delegation_grant_digest(value)` / `delegation_chain_digest(digests)` / `validate_delegation_chain(...)`：proof trust lookup 返回经权威材料验证的 key、signer principal 与实际 signer workload；非根 grant 的每个 proof signer workload 必须等于父 `delegate_workload_id`。同时校验 audience、tenant/caller、current state 引用、root→leaf 链、时间、深度、action/resource/field projection、非空 `resource_constraints`/DataScope 的摘要与父级等值或 `AND[parent,extra]` 收窄以及撤销；不创建运行时第二授权事实源。

`foundation_contract.policy` 提供 S05 纯编译、摘要和求值 API：

- `validate_policy_scope` / `policy_scope_rank`：验证 GLOBAL/TENANT/CALLER 条件组和 Foundation 生成的 `scope_key`，并给出固定合成顺序。
- `normalize_policy_expr` / `validate_policy_expr` / `evaluate_policy_expr` / `policy_expr_digest` / `validate_hook_expression`：闭合算子/来源/字段、发布与运行预算及类型化求值；AND/OR 必须在发布和运行两处保持 canonical，`STRING_SET` 按完整元素 JCS bytes 排序且逆序输入在 digest 前稳定规范化；Hook 同时接受 legacy `{operator:"TRUE"}` 与完整 PolicyExpr。
- `validate_data_scope` / `data_scope_digest` / `compile_data_scope` / `resolve_data_scope` / `attenuate_data_scope`：校验映射、字段/类型/feature/digest，精确推导 `required_features`，生成语言无关查询计划，并只允许父级等值或 `AND[parent,extra]`。
- `policy_source_material` / `policy_source_digest` / `policy_composition_material` / `policy_composition_digest` / `rbac_input_digest` / `policy_rbac_inputs_material` / `policy_rbac_inputs_digest`：返回可独立复算的摘要 preimage 与 digest。
- `validate_role_permission` / `validate_role_definition` / `validate_role_binding` / `compile_policy_fragment` / `policy_fragment_digest`：过滤非 ACTIVE/时间窗外输入，验证 active role/binding revision，逐 binding×permission 生成稳定规则并构造单 scope fragment；fragment 的重复 rule/effective-action identity 整体拒绝，inactive binding 只保留为历史 RBAC input digest 材料且不解析 stale revision。
- `compile_policy_bundle` / `validate_policy_bundle` / `evaluate_policy_bundle` / `validate_policy_head`：按 GLOBAL→TENANT→CALLER 合成完整策略，检查依赖/composition/RBAC/ManifestSet/content digest、DENY 优先求值和 head 单调/恢复检查点。
- `validate_delegation_constraints`：验证 DelegationGrant 的 PolicyExpr/DataScope 与摘要成对关系并执行父级收窄。

第 1 轮独立审查后的 Policy 契约边界进一步固定为：DIRECT 规则 source digest 必须从完整 source preimage 重算并与 revision 一致；完整重复或 revision identity 冲突的 RoleDefinition/RoleBinding 拒绝；所有集合按 RFC 8785 canonical bytes 排序；bundle `rbac_inputs` 逐项绑定 dependency scope/per-source RBAC digest；`manifest_set_digest` 始终从 bundle 的 rules/effective actions 重算，显式 action map 必须精确相等；`required_features` 从 ROLE_BINDING、PolicyExpr 与 effective actions 推导，未知 feature 拒绝；PolicyHead previous/current 必须同 scope，compiler owner/version/revision 与恢复字段不得降级；RBAC 编译/dispatcher 要求显式 `effective_now`；运行期拒绝未排序、重复或额外的 AND/OR；null/缺失 tenant 的 principal selector 稳定按不匹配处理；无序 feature 先规范化且 public compile input 保持 fallback-free 闭合；dispatcher 的缺字段统一为 `invalid_request`。

第 3 轮进一步固定：`STRING_SET` 以完整元素的 canonical JCS bytes 排序，线值逆序先规范化为相同集合，AND/OR 则仍拒绝非 canonical 写值；DataScope features 必须从实际 source、算子和字段映射精确推导；fragment 的重复 identity 不能借摘要去重掩盖；inactive binding 只进入历史 RBAC input digest，不得解析 stale role revision；`PolicyCompileInput` 是生成 schema，`resource_attribute_types` 为 resource-type URN 数组，`resource_attribute_type_map` 为 attribute-name→type 映射，两字段同时必填并接受 Schema 与 Contract 双层闭合，旧单字段输入无效。

`foundation_contract.context_envelope` 提供 S04 上下文与传输绑定纯函数/测试 adapter：

- `validate_resource_facts(value, resource_descriptor=...)` / `resource_facts_digest(...)`：按 ResourceDescriptor 校验 attribute 名称、required 与类型，返回完整 `{resource_id,version,attributes}` canonical bytes/digest；`STRING_SET` 摘要前排序，NUMBER 必须有限。
- `validate_authorization_scope(value, effective_action=..., resource_descriptor=..., declared_fields=..., expected_resource_instance_digest=...)` / `authorization_scope_digest(...)`：绑定 action/resource/selector/freshness/approval/deadline/operation/payload/ResourceFacts digest、field projection 和 DataScope/digest 成对关系；拒绝 unknown field、collection/instance 替换、instance 摘要替换与跨 hop DataScope 扩权。
- `attenuate_authorization_scope(parent, child, ...)`：只允许 field projection、freshness、approval 与 deadline 的机械缩窄，并要求 `parent_scope_digest` 等于父完整 scope 摘要；action/resource/operation/payload/facts/selector 必须逐字段相等。
- `validate_action_invocation(value, expected_scope=VerifiedAuthorizationScope, ...)`：实际调用对象不携带 `expected_scope` 或 ResourceFacts 自报 digest；比较基准只能由成功验签的 Envelope 或受信派生器生成，并以私有不透明 provenance snapshot 密封。裸 dict、普通对象、自报 scope/digest、缺失或伪造 seal 均使 ActionInvocation 校验失败。函数重算 facts digest，要求 action/resource/operation/payload 精确匹配，field projection 只能是签名值子集。
- `HTTPBody.create(raw_bytes, content_type=...)`、`normalize_semantic_headers(...)`、`build_request_binding(...)`、`verify_request_binding(...)`、`request_binding_digest(...)`：绑定规范化 method/URI/query 顺序、raw body bytes、semantic header 值序和 operation。`HTTPBody` raw bytes 私有，仅在同一次受控 build/verify 内使用，不提供公共 raw getter；`content_type` 在上限 256 字符、byte length 上限 16777216。凭证扫描按结构路径做精确豁免，只允许明确的 `authorization_scope` 与 `token_id_digest` 结构位置通过；extension 或 semantic header 使用同名键不获得豁免。header 名与扩展键仍先按 camel/kebab/snake 边界 tokenize，access/auth/token/secret/credential 等认证语义即使不含 Bearer 值也拒绝。同时拒绝 query 重名、空 query、重复 content-type、body/header/content-type 或实际请求篡改。
- `verify_context_envelope(compact_jws, trust_view=..., ...)`：保护 header 必须为 `typ:"omni-context-envelope+jws"` 与 `context_envelope_digest_domain`；先通过注入 trust view 解析 workload key 并完成 Ed25519 验签，再校验 signed canonical payload、ActorContext、assertion digest、identity revision、Scope、RequestBinding、audience、deadline、hop/parent 与 traceparent，返回带原始 JWS ASCII digest 的 `VerifiedContext`。返回的 `.scope` 是只能由可信验证路径构造的 `VerifiedAuthorizationScope`；Python 仅用模块私有 `WeakKeyDictionary` 注册 verified 对象身份，registry 中只存私有 canonical bytes；实例不保存 security snapshot，反射、替换公开字段或 re-copy 都不能伪造 provenance。`iat/nbf/exp` 保持 schema 的 NumericDate 上界；合法 schema 输入超出语言可表示时间时统一抛 `invalid_request`，不得泄漏未分类异常。`sign_context_envelope(...)` 只用于 test fixture。后续 hop 的 `parent_envelope_digest` 是 raw parent JWS ASCII 的普通 SHA-256，不带额外 domain。`aud` 只限定接收 workload，不能决定 tenant/caller；共享 audience 的 multi-tenant mapping 仍为 UNCOVERED 注册事实源。
- `ReplayGuard.consume(VerifiedContext)`、`InMemoryReplayStore`：keyspace 为 `(iss,aud,jti)`；LOCAL_READ消费 jti，重复/异 binding/持久记录重放拒绝；PUBLIC 豁免没有调用方布尔开关，只能由已验证 scope、已验证 EffectiveActionDescriptor 以及无 session/delegation/assertion 的 CALLER_ONLY ActorContext 共同派生；LOCAL_READ 始终消费 jti。adapter 仅用于测试。
- `InMemoryNonceStore.consume(...)`：独立 keyspace `(purpose,nonce)`，要求 128..256 bit canonical base64url nonce；不可用、过期或重放 fail-closed。该 adapter 不与 ReplayStore 共享状态。
- `sign_async_context_record(...)` / `async_context_record_digest(...)` / `verify_async_context_record(..., trust_view=...)` / `restore_async_context_record(..., current_actor=...)`：JWS payload 必须逐字节等于去除自身 digest/signatures 的 canonical record body，并真实完成 Ed25519 验签与 `record_digest` 重算；纯 verify 只验证签名、结构和记录自身的时间/匹配关系，restore/admission 还强制 current actor，且 session/delegation/assertion reference 必须双向 presence 相等：原值 null 时 current 必须 null，原值非 null 时必须完整 canonical 对象相等；session/delegation 不得做字段子集或仅语义等价比较。拒绝持久 `scope_digest`、凭证、过期 record、错误 workload/kid、tenant/session/delegation/assertion 的替换或单边 presence。

稳定错误分类：非法结构、非法 URI、非 UTC time、reader/feature 不兼容、categories/freshness、协议混填、CSP、EventSchema、未知扩展、签名 header/重复 kid 和字段投影越界为 `invalid_request`；URN 构造为 `invalid_urn`；digest 绑定失败为 `integrity_error`；同 revision 冲突、revision 回退为 `revision_conflict`；namespace 越权、跨 tenant 或过期事实为 `forbidden`。纯验证不执行写、发消息、签 Grant/Permit 或产生成功审计。

`WorkloadDescriptor.key_thumbprints` 可省略；出现时仍要求字符串数组且元素唯一。`NamespaceOwnership.tenant_id` 与 `delegation_id` 均为可选字段：`GLOBAL` 禁止出现 `tenant_id`，`TENANT` 必须出现，未委托时直接省略 `delegation_id`，不得写 `null`。Manifest 的 `module_namespace` 必填，事件类型只能使用该反向域名的严格段后缀。所有 `time` 和 `effective_now` 固定为 `YYYY-MM-DDTHH:mm:ss.sssZ`，恰好三位小数且使用字面 `Z`。Manifest 与微前端签名只做 Compact protected header 结构、`crit:["b64"] + b64:true` 注册扩展、allowlist 字段和重复 `kid` 拒绝；生产 TrustBundle 查找与加密验签仍为 UNCOVERED。

`EventSchema` 使用递归闭合的 `SchemaNode`：properties 中每个值必须是 Schema 节点对象，节点 type 只能是 `string`、`number`、`integer`、`boolean`、`null`、`array` 或 `object`；数组必须带递归 `items`，对象必须带闭合 properties 和 `additionalProperties:false`，raw scalar/array 作为属性定义会被拒绝。`event_type` 每段固定为 `[a-z][a-z0-9-]{0,62}`，并按段验证其动态 `module_namespace` 前缀和至少一个后缀段。

固定 digest domain 由 generated catalog 提供，调用方不能替换：Manifest、ManifestSet、EffectiveActionDescriptor、ApprovalOperation、ApprovalRequest operation/payload、EventSchema，S03 的 PrincipalContext、ExecutionContext、ActorContext、ActorAssertion、ExternalSubject、FieldProjection、DelegationGrant/Chain，S04 的 ContextEnvelope、AuthorizationScope、ResourceFacts、RequestBinding、SemanticHeaders、HTTPBody、AsyncContextRecord，以及 S05 的 PolicyScope、PolicyExpression、PolicySource、PolicyFragment、PolicyComposition、PolicyRBACInputs、PolicyBundle、PolicyHead、DataScope/Plan 与 PolicyDecision 分别使用 Wire 第 1.3 章/第 5/6/7 章既定 domain。除 HTTPBody 对 raw bytes 使用 `SHA-256(UTF-8(domain) || 0x00 || raw_body)` 外，JCS 对象统一为 `SHA-256(UTF-8(domain) || 0x00 || JCS(value))`。

兼容元数据仍为 Contract `1.0`、`min_reader_minor=0`；S05 通过公开 schema/vector/API 表达 Policy capability，不增加新的 reader feature 门槛。生成 catalog/schema/vector 与 generator 局部版本为 `0.5.0`。T01 历史、RegistrationFacts 四态、S02、S03 与 S04 向量字节保持不变；Hook legacy TRUE 继续合法，DelegationGrant/AuthorizationScope 的 null/null 兼容语义继续合法，没有引入用户自定义算子、`ALL`、额外 normalization、默认 revision、可降级 category、派生 digest 信任或兼容层。

## 向量与回归

`contract/generated/vectors/` 当前执行 487 条向量（130 accepted / 357 rejected）：历史六文件 170 条（41/129）、Manifest 103 条（27/76）、S03 64 条（14/50）、S04 58 条（16/42），Policy 92 条（32 accepted / 60 rejected）。第 3 轮新增 16 条 Policy 向量，accepted +7、rejected +9。独立 Descriptor JWS 制品为 75 条（6/69）。S05 `policy_scope_validate`、`policy_expr_validate`、`hook_expression_validate`、`data_scope_digest`、`data_scope_compile`、`delegation_constraints_validate`、`policy_source_digest`、`policy_fragment_digest`、`policy_composition_digest`、`policy_rbac_inputs_digest`、`policy_rbac_compile`、`policy_bundle_compile`、`policy_bundle_validate`、`policy_decision`、`policy_head_validate` 与 `authorization_data_scope_validate` 继续执行同一语言的公共语义。

下游 runner 的输入和输出形状固定如下；`value_ref` 已由生成器展开为 `value`，跨语言实现不需要读取 Wire 的引用语法：

| operation | input | accepted 结果 |
| --- | --- | --- |
| `manifest_validate` | `value` 及可选 `registered_extension_namespaces`、`namespace_ownerships`、`effective_now` | `canonical_hex` 与 `digest` |
| `manifest_submission` | `value`、`existing` | `status=ACCEPTED/IDEMPOTENT` |
| `manifest_set_validate` | `value` | 排序去重 entries 的 `canonical_hex` 与 `digest` |
| `effective_action_validate` | `value`、`manifest`、两个 promotion flags、可选 `approval_request_effective` | minus-self-field `canonical_hex` 与 `digest` |
| `approval_request_derive` | target scope/action、完整 ApprovalOperation、两个 field projection | operation `canonical_hex`/`digest`、`operation_digest`、`payload_digest` |
| `urn_validate` | `kind`、`value` | 仅 accepted；输出 canonical 等于输入 |
| `namespace_validate` | ownership、kind、candidate URN、`effective_now` | 仅 accepted |
| `principal_context_digest` | 完整 PrincipalContext | canonical bytes 与 `principal_digest` |
| `execution_context_digest` | 完整 ExecutionContext | canonical bytes 与 `execution_context_digest` |
| `external_subject_digest` | `{issuer,subject}` | canonical bytes 与 subject digest |
| `field_projection_digest` | `{fields}` | canonical bytes 与 field projection digest |
| `actor_context_validate` | 完整 ActorContext | minimum projection canonical bytes 与 digest |
| `actor_assertion_digest` | 完整签名 ActorAssertion | 去除 signatures 的 canonical bytes 与 digest |
| `actor_assertion_verify` | assertion、test-only key fixture、expected issuer/audience、effective time | assertion digest、实际 key reference、完整 execution/actor context digest |
| `delegation_validate` | signed grants、test-only proof keys、expected audience、current state references、principal bindings、effective time、revoked IDs | chain canonical bytes/digest、chain refs 和 remaining depth |
| `policy_scope_validate` | PolicyScope | canonical bytes 与 scope rank |
| `policy_expr_validate` / `policy_expr_digest` | PolicyExpr、资源类型与 attribute-name→type 映射 | canonical bytes 与 digest；STRING_SET 按完整元素 JCS bytes canonicalize |
| `hook_expression_validate` | legacy TRUE 或完整 PolicyExpr | canonical expression |
| `data_scope_digest` / `data_scope_compile` | DataScope、字段映射/feature/expected resource/revision | canonical bytes、digest 与语言无关 query plan；features 精确推导 |
| `delegation_constraints_validate` | resource_constraints/DataScope 及可选 parent | 校验后 canonical bytes 与 digest |
| `policy_source_digest` / `policy_composition_digest` / `policy_rbac_inputs_digest` | 对应闭合 preimage 输入 | canonical bytes 与 digest |
| `policy_rbac_compile` | scope、roles、bindings、effective actions、effective time | fragment/rule canonical bytes 与 digest；重复 identity 拒绝，inactive stale revision 不解析 |
| `policy_bundle_compile` / `policy_bundle_validate` | 闭合 PolicyCompileInput、Manifest action 映射、目标 scope | 完整 PolicyBundle canonical bytes 与 content digest |
| `policy_decision` | PolicyBundle、求值环境、effective time | Decision、matched rule IDs、约束与决策 digest；ERROR 映射 DENY |
| `policy_head_validate` | current/previous head、bundle、恢复检查点 | canonical bytes 与 head digest |
| `authorization_data_scope_validate` | AuthorizationScope、EffectiveActionDescriptor、ResourceDescriptor、映射 | canonical bytes 与 digest；null/null 或成对非空 |
| `authorization_scope_validate` | 完整 scope、effective action、ResourceDescriptor、declared fields、可选实际 instance digest | scope canonical bytes 与 `scope_digest` |
| `resource_facts_validate` | ResourceFacts、ResourceDescriptor | canonical bytes 与完整 facts digest |
| `action_invocation_validate` | actual invocation、由验签 Envelope/受信派生器生成的 `VerifiedAuthorizationScope` seal、effective action、ResourceDescriptor、declared fields | 已验证 scope canonical bytes 与 digest |
| `semantic_headers_digest` | lowercase name → string[] | headers canonical bytes 与 digest |
| `http_body_digest` | `raw_base64` 与可选 content-type | raw-body domain digest |
| `request_binding_build` / `request_binding_validate` | method、URI、raw body、semantic headers、operation；validate 另有 binding | RequestBinding canonical bytes 与 digest |
| `raw_envelope_digest` | 原始 compact JWS ASCII | 无额外 domain 的原始 JWS digest |
| `context_envelope_validate` | compact JWS、test-only workload trust、effective action、ResourceDescriptor、declared fields、issuer/workload/audience/time | 内部构造 `VerifiedAuthorizationScope`；向量输出 scope digest、request binding digest、jti、verified kid 与 raw JWS digest；NumericDate 转换溢出为 `invalid_request` |
| `scope_attenuate` | parent/child scope、同 action/resource facts | child canonical bytes 与 digest |
| `replay_consume` | compact JWS、test-only workload trust、effective action、expected audience/time、initial records | 仅 accepted；可选 jti；PUBLIC 豁免由已验证事实派生 |
| `nonce_consume` | purpose、nonce、valid_until、effective time、initial records | 仅 accepted |
| `async_context_validate` | signed record、test-only workload trust、effective action/resource、declared fields、original workload、effective time | 纯记录验证；输出 signed record body canonical bytes、`record_digest` 与 verified kid，不执行 current actor admission |
| `async_context_restore` | 同 validate，并强制 current actor | 先纯验证，再要求 principal/epoch/revision 前进；session/delegation/assertion presence 双向一致，非 null session/delegation 必须完整 canonical 相等；拒绝单边 null、漏字段或替换 |

`approval_request_derive` 的 `canonical_hex` 是固定三字段 `ApprovalRequestOperation` 的 JCS 字节；payload canonical bytes 由完整 ApprovalOperation 重算，向量用 `payload_digest` 给出答案。拒绝向量不得返回任何 canonical/digest/status 字段。`manifest.reject.event-schema-empty-node` 明确覆盖空 JSON Schema 节点 `{}`，Contract 要求每个事件 schema 节点声明 `type`。`HookDescriptor.expression` 在 S05 同时接受 legacy `{operator:"TRUE"}` 和完整 PolicyExpr；legacy 形态不得由 SDK 转换或扩展。

每个 Machine vector 都带相同的 `forbidden_side_effects` 列表。Contract 测试直接调用上述实现并独立重算 accepted canonical bytes/digests；拒绝向量不得携带伪造派生输出。identity-context 向量制品显式标注 `test_only`，其 key/trust fixture 不构成生产 TrustBundle。S04 Envelope 与 Async record 向量使用真实 Ed25519 test-only key/trust fixture；生产 trust 明确为 `UNVERIFIED/UNCOVERED`。S05 Policy 向量由 Contract、Python、TypeScript 与 conformance 实际执行，wheel、sdist、npm tarball 三个隔离消费者各运行 92 条 Policy 向量并必须得到 32 accepted / 60 rejected 后，S05 才可声明跨语言绿色。

## 未覆盖边界

- `registration_revision` 的首次分配值、并发与恢复分配规则仍是 UNCOVERED；示例中的显式 revision 只证明语法与摘要，不选择首值。
- ContextEnvelope 与 AsyncContextRecord 的生产 TrustBundle bootstrap/key 当前状态、真实 workload issuer 解析与持久恢复仍为 UNCOVERED；本片使用注入 test-only trust view 完成真实 Ed25519 验签。
- 完整 `ApprovalOperation`、ApprovalCase/Grant/Permit、Trust/Snapshot/Fence 仍是后续领域；本片只提供申请操作所需的 operation/payload 派生入口。
- S05 实现 Policy/RBAC/PolicyExpr/DataScope 的纯编译与求值，不代表真实 Policy 服务、持久策略 DB/cache、在线发布接口、业务数据源、SQL 编译器或查询执行器已实现。
- `SERVER_SESSION` 作为独立 principal 形态、真实 Trust/Fence、HTTP/MCP/WebSocket 服务、Event/Audit/Usage 全量对象和真实组件不属于本片。
- ReplayStore/NonceStore 仅为进程内测试 adapter；跨实例/重启持久化、原子数据库边界、灾备水位与恢复证明仍为 UNCOVERED。
- 真实 Foundation/IdP/Postgres/Collector、真实副作用、完整 L2/L3、生产门禁与 Core/SDK GA 均未覆盖；测试 schema/vector 不能当作生产实现或互操作证据。
