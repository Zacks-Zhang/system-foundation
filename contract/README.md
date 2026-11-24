# Foundation Contract

本包从 `docs/design/foundation/wire-contract.md` 的 `foundation-contract` 机器块生成闭合 JSON Schema 2020-12、OpenAPI 3.1 components/paths、catalog 和语言中立向量。当前交付是 Foundation FC/FS-00 的 S03 Principal/Execution/Assertion/Delegation 身份纵切，并保留 T01/S02 全部行为；它不是完整线对象、真实 Foundation Core、生产许可或 SDK GA。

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

## S03 对象与 schema

生成 catalog 当前包含 37 个 schema 和 47 个制品（其中 46 个进入 artifact identity，catalog 自身不计入自引用列表）。S03 在 T01/S02 基线上新增：

- PrincipalContext、ExecutionContext、ActorContext；
- ActorAssertionReference、ActorAssertion、ActorAssertionVerificationEvidence；
- AssertionExecutionFacts、AssertionActorContext；
- ExternalSubject、FieldProjection、DelegationGrant。

既有 S02 对象保持：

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

S03 的 PrincipalContext、ExecutionContext 与 ActorAssertionVerificationEvidence extensions 只检查 namespace 语法、bounded JSON 和凭证材料拒绝；本片没有 namespace 注册事实源，因此 registered namespace enforcement 明确为 UNCOVERED。

OpenAPI 继续包含既有最小路径：Manifest 提交、Manifest revision 读取、Workload registration 提交和 RegistrationFacts 状态读取。S03 新增身份对象均作为标准 OpenAPI components 发布，没有虚构身份 HTTP 路径；第 10 章其余路径、审批 Case/Grant/Permit 端点和真实 HTTP handler 仍由后续切片实现。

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
- `sign_delegation_grant(...)` / `delegation_grant_digest(value)` / `delegation_chain_digest(digests)` / `validate_delegation_chain(...)`：proof trust lookup 返回经权威材料验证的 key、signer principal 与实际 signer workload；非根 grant 的每个 proof signer workload 必须等于父 `delegate_workload_id`。同时校验 audience、tenant/caller、current state 引用、root→leaf 链、时间、深度、action/resource/field projection 衰减和撤销；不创建运行时第二授权事实源。

稳定错误分类：非法结构、非法 URI、非 UTC time、reader/feature 不兼容、categories/freshness、协议混填、CSP、EventSchema、未知扩展、签名 header/重复 kid 和字段投影越界为 `invalid_request`；URN 构造为 `invalid_urn`；digest 绑定失败为 `integrity_error`；同 revision 冲突、revision 回退为 `revision_conflict`；namespace 越权、跨 tenant 或过期事实为 `forbidden`。纯验证不执行写、发消息、签 Grant/Permit 或产生成功审计。

`WorkloadDescriptor.key_thumbprints` 可省略；出现时仍要求字符串数组且元素唯一。`NamespaceOwnership.tenant_id` 与 `delegation_id` 均为可选字段：`GLOBAL` 禁止出现 `tenant_id`，`TENANT` 必须出现，未委托时直接省略 `delegation_id`，不得写 `null`。Manifest 的 `module_namespace` 必填，事件类型只能使用该反向域名的严格段后缀。所有 `time` 和 `effective_now` 固定为 `YYYY-MM-DDTHH:mm:ss.sssZ`，恰好三位小数且使用字面 `Z`。Manifest 与微前端签名只做 Compact protected header 结构、`crit:["b64"] + b64:true` 注册扩展、allowlist 字段和重复 `kid` 拒绝；生产 TrustBundle 查找与加密验签仍为 UNCOVERED。

`EventSchema` 使用递归闭合的 `SchemaNode`：properties 中每个值必须是 Schema 节点对象，节点 type 只能是 `string`、`number`、`integer`、`boolean`、`null`、`array` 或 `object`；数组必须带递归 `items`，对象必须带闭合 properties 和 `additionalProperties:false`，raw scalar/array 作为属性定义会被拒绝。`event_type` 每段固定为 `[a-z][a-z0-9-]{0,62}`，并按段验证其动态 `module_namespace` 前缀和至少一个后缀段。

固定 digest domain 由 generated catalog 提供，调用方不能替换：Manifest、ManifestSet、EffectiveActionDescriptor、ApprovalOperation、ApprovalRequest operation/payload、EventSchema，以及 S03 的 PrincipalContext、ExecutionContext、ActorContext、ActorAssertion、ExternalSubject、FieldProjection、DelegationGrant/Chain 分别使用 Wire 第 1.3 章的既定 domain，算法统一为 `SHA-256(UTF-8(domain) || 0x00 || JCS(value))`。

兼容元数据仍为 Contract `1.0`、`min_reader_minor=0`，feature 集保持 `approval-grant-v1` 与 `resource-instance-digest-v1` 不变；本片把生成的 catalog/schema/vector 局部版本从 `0.2.0` 推进到 `0.3.0`。T01 的 170 条历史向量字节、RegistrationFacts 四态与 S02 103 条向量保持不变，没有引入别名、默认 revision、可降级 category 或兼容层。若发现已发布 GA 消费者依赖旧 catalog 的固定 schema 数量，应停止并升级兼容决策。

## 向量与回归

`contract/generated/vectors/` 当前执行 337 条向量：T01 历史 170 条保持 41 accepted / 129 rejected；原 RegistrationFacts 25 条保持 7/18 和四态 A；S02 的 103 条保持 27/76；S03 新增 64 条为 14 accepted / 50 rejected。S02 向量操作名保持不变，S03 新增 `principal_context_digest`、`execution_context_digest`、`external_subject_digest`、`field_projection_digest`、`actor_context_validate`、`actor_assertion_digest`、`actor_assertion_verify`、`delegation_validate`。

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

`approval_request_derive` 的 `canonical_hex` 是固定三字段 `ApprovalRequestOperation` 的 JCS 字节；payload canonical bytes 由完整 ApprovalOperation 重算，向量用 `payload_digest` 给出答案。拒绝向量不得返回任何 canonical/digest/status 字段。`manifest.reject.event-schema-empty-node` 明确覆盖空 JSON Schema 节点 `{}`，Contract 要求每个事件 schema 节点声明 `type`。`HookDescriptor.expression` 在 S02 只接受 `{operator:"TRUE"}`，不是完整 PolicyExpr；完整表达式归 S05。

每个 Machine vector 都带相同的 `forbidden_side_effects` 列表。Contract 测试直接调用上述实现并独立重算 accepted canonical bytes/digests；拒绝向量不得携带伪造派生输出。identity-context 向量制品显式标注 `test_only`，其 key/trust fixture 不构成生产 TrustBundle。Python/TypeScript/conformance 必须执行同一 catalog 操作后，S03 才可声明跨语言绿色。

## 未覆盖边界

- `registration_revision` 的首次分配值、并发与恢复分配规则仍是 UNCOVERED；示例中的显式 revision 只证明语法与摘要，不选择首值。
- 完整 `ApprovalOperation`、AuthorizationScope、ApprovalCase/Grant/Permit、Policy/Trust/Fence 仍是后续领域；本片只提供申请操作所需的 operation/payload 派生入口。
- 完整 PolicyExpr、DataScope 与 S05 后续字段策略不属于本片；DelegationGrant 当前只接受 `null` PolicyExpr/DataScope，并实现可表达的 field projection 缩窄。
- `SERVER_SESSION` 作为独立 principal 形态、Context Envelope、Trust/Fence、HTTP/Event/Audit/Usage 全量对象和真实组件不属于本片。
- 真实 Foundation/IdP/Postgres/Collector、真实副作用、完整 L2/L3、生产门禁与 Core/SDK GA 均未覆盖；测试 schema/vector 不能当作生产实现或互操作证据。
