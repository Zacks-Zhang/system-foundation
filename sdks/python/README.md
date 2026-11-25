# Foundation Python SDK（Contract 1.0 S05 Policy/RBAC/DataScope 纵切）

本包提供 Python 3.12 的生成类型、JCS/摘要、PolicyBundle/RBAC/PolicyExpr/DataScope、Manifest/Resource/Action/URN、RegistrationFacts、Principal/Execution/ActorAssertion/Delegation，以及 ContextEnvelope、AuthorizationScope、ActionInvocation、RequestBinding、Replay/Nonce 与 AsyncContextRecord 语义。当前不是完整 SDK GA，不包含真实 Policy 服务、真实 IdP/Fence/Core、生产 TrustBundle、持久 replay 或完整本地 PEP。

当前 catalog 为 63 份 JSON Schema（61 个顶层 object）、10 个向量文件、74 个 artifacts（连同 catalog 共 75 个生成 JSON 文件）；向量为 487 条（130 accepted / 357 rejected），其中 Policy 92 条（32 accepted / 60 rejected）、历史六文件 170 条（41 accepted / 129 rejected）、Manifest 103 条（27 accepted / 76 rejected）、身份领域 64 条（14 accepted / 50 rejected）、上下文领域 58 条（16 accepted / 42 rejected）、Descriptor JWS 75 条（6 accepted / 69 rejected）。第 3 轮相对 Policy 第 2 轮新增 16 条，accepted +7、rejected +9。

- Catalog digest：`sha256:968b973b5018dae944a52b21c8229d818345ebe023d4ad7e259471128a73461d`
- Catalog file SHA-256：`e3c031a35c1de5fb690c815c68e56fed87a29cae2a58e436068ab8695d48b2e5`
- Wire source SHA-256：`30659f2210756f223f2e4a8bbb364ed0de42eecf93b16916fefc79bd11c10de1`
- OpenAPI SHA-256：`0f5212d1d9d016ded2155857a4705c253ff8d2bb2409d436f492fe8cf82d256a`
- Identity vector SHA-256：`63447fa6d4aa7b0ac547ac9cb04c999c4389e877db27f65a8fbba2cdf55afc78`
- Context vector SHA-256：`92be56afae74f26c9a64b5cdfbfc91d1b32e81ad694fbfcacba976919123d4d6`
- Policy vector SHA-256：`b0b2a3689759c341dfab4fba1a3e479a281318ec667a2ce227c3dcab35e9285e`

## 安装与生成

在仓库根目录使用锁文件创建开发环境：

```bash
uv sync --project sdks/python --frozen
uv run --project sdks/python --frozen foundation-sdk-generate \
  --catalog contract/generated/catalog.json
uv run --project sdks/python --frozen foundation-sdk-generate \
  --catalog contract/generated/catalog.json --check
```

线类型只能从上述 catalog 及其 digest 绑定的 63 份 JSON Schema 生成。生成器支持当前 Contract 使用的 `$ref`、`$defs`、`oneOf`、`anyOf`、`allOf`、nullable/type 数组、`Literal` 和有界 map；未知或无法准确表达的结构直接失败，不用 `Any` 掩盖。若独立 schema 与同一闭合内联结构生成相同 Python 类型名，生成器只复用完全一致的字段与必填集合，其它碰撞仍失败。不要手改 `src/foundation_sdk/_generated`，也不要在业务代码中另建线对象默认值。

## Manifest、Resource、Action 与 URN

公共入口从 `foundation_sdk` 导出 Manifest 领域根类型和以下 API；`manifest_preimage` 可从公开的 `foundation_sdk.manifest` 模块使用：

```text
manifest_digest / validate_manifest / check_manifest_submission
validate_manifest_set
effective_action_digest / validate_effective_action / required_effective_category
derive_approval_request
validate_urn / validate_namespace_ownership / event_schema_digest
manifest_preimage（foundation_sdk.manifest）
```

`Manifest` 的摘要为去除 `manifest_digest`、`signatures` 后，对无序字段去重排序、执行 RFC 8785 JCS，再计算：

```text
SHA-256("omni.foundation.manifest.v1" || 0x00 || canonical_json(body))
```

```python
from foundation_sdk import manifest_digest, validate_manifest

checked = validate_manifest(manifest)
assert checked.digest == manifest["manifest_digest"] == manifest_digest(manifest)
```

关键边界：

- accepted/active/disabled/revoked 是由 RegistrationFacts 表达的 Foundation 当前生命周期事实，不回写不可变 Manifest；Manifest 校验成功不等于 accepted、active 或已授权。
- `module_namespace` 是必填 reverse-DNS namespace，所有 event type 必须位于该 namespace 下。`workload.key_thumbprints` 可缺省；缺省不等于任意 key 已受信任。
- 所有 Contract 1.0 时间必须使用 UTC `Z` 且秒后恰好 3 位毫秒，例如 `2026-11-23T10:00:00.000Z`。同一 `(publisher_id, module_id, manifest_revision)` 同 digest 重提返回 `IDEMPOTENT`；提交先扫描全部 existing，任一冲突优先返回 `revision_conflict`，低于已有最大 revision 也返回 `revision_conflict`。
- Manifest 的 `min_reader_minor` 和 `required_features` 必须由当前 reader 完整支持。
- ManifestSet 按完整 entry canonical bytes 去重，并按 `publisher_id/module_id/manifest_revision/manifest_digest/action` 的 UTF-8 字节排序；同一 revision 绑定不同 digest 时拒绝。
- `ActionDescriptor.declared_category` 只是声明输入。运行期和 fresh/approval 语义只使用签名 `EffectiveActionDescriptor.effective_category`。任何 Policy/Hook 审批要求都必须提升为 `CRITICAL_APPROVAL`，并同时绑定模板 revision、OA capability、独立申请 action 和字段投影；不得在请求期降级。
- Foundation 通用 action 有最低风险：create/update 不低于 `LOCAL_WRITE` 且必须副作用与幂等，delete 不低于 `LOCAL_WRITE`，manage 不低于 `FRESH_SENSITIVE`，execute 不得为 `PUBLIC_NONSECURITY`。同一 action 的多个审批 Hook 若绑定不同模板必须拒绝。
- 审批申请 operation 和 payload 使用不同 domain。`derive_approval_request` 只派生 S02 所需的两个 digest 与字段投影，不实现 S07 的 Case/Grant/Permit。
- 目标字段投影为 `null` 时表示无限制；显式 `{fields:[]}` 是 deny-all，任何非空申请投影都必须拒绝。
- URN 只接受规定的小写 ASCII 文法；原字节就是 canonical form。不得做 Unicode NFC、大小写或 punycode 修正。namespace 归属只按 `:`、`.` 和 `/` 的完整段边界判断，不允许字符串前缀冒充。
- `NamespaceOwnership.tenant_id`/`delegation_id` 使用字段缺席表达无值，GLOBAL 禁止出现 tenant_id，TENANT 必须存在；tenant namespace 仍按运行时段长和文法验证。
- `validate_namespace_ownership` 的 `kind` 支持 `namespace`、resource、action、capability 和 meter。Manifest 带 ownership 校验时，module_namespace 与全部 resource/action/meter namespace 都必须由同一 publisher 的 ownership 覆盖。
- EventSchema 使用递归 `SchemaNode`：每个节点必须是带受支持 `type` 的对象，属性值位置只能放 SchemaNode 对象；object 节点必须 `additionalProperties:false`、具有非空 properties，且 `required` 是其子集；array 节点必须有 items。同时禁止远程 `$ref`、脚本、求值器和自定义转换关键字。
- `event_type` 必须严格位于 `module_namespace` 下并至少增加一个后缀段；每段为 1..63 字节的 `[a-z][a-z0-9-]*`，数字不能作为段首，空段和尾随点拒绝。
- Manifest 与 Microfrontend artifact 的 Compact JWS 必须包含规范的 protected header，`digest_domain` 与对象用途一致，同一签名数组不得重复 `kid`。`crit` 仅允许精确值 `["b64"]` 且必须同时携带 `b64:true`；`b64:false`、单独 `b64` 或未知 `crit` 均拒绝。

所有 Manifest API 对输入做深复制后验证，不原地修改调用方对象；拒绝路径不返回部分 canonical/digest 或派生 digest。

## RegistrationFacts

公共入口导出 `RegistrationFacts`、`registration_facts_digest` 和 `validate_registration_facts`。对象只含闭合的 `manifest` 与 `workload`，不含 `microfrontends`：

- manifest.state 的合法线值为 `ACCEPTED`、`ACTIVE`、`DISABLED`、`REVOKED`。
- workload.state 保持 `ACTIVE`、`DISABLED`、`REVOKED`；`ACCEPTED` 不是合法 workload 状态。
- 默认读取模式接受上述合法状态；只有 `executable=True` 且 manifest/workload 都为 `ACTIVE` 时才通过执行门禁。读取成功本身不是执行许可。

```python
from foundation_sdk import registration_facts_digest, validate_registration_facts

facts = {
    "manifest": {
        "publisher_id": "pub_example",
        "module_id": "mod_example",
        "manifest_revision": "42",
        "manifest_digest": "sha256:" + "1" * 64,
        "state": "ACTIVE",
    },
    "workload": {
        "workload_id": "wl_example",
        "state": "ACTIVE",
        "revision": "7",
    },
}

# 示例自行计算 fixture digest；生产必须使用已验证 Fence 响应所绑定的 digest。
digest = registration_facts_digest(facts)
validate_registration_facts(
    facts,
    expected_manifest_digest=facts["manifest"]["manifest_digest"],
    expected_workload_id=facts["workload"]["workload_id"],
    registration_facts_digest=digest,
    executable=True,
)
```

`registration_facts_digest(value)` 对完整 `{manifest,workload}` 的 RFC 8785 JCS 字节计算 `SHA-256("omni.foundation.registration-facts.v1" || 0x00 || canonical_json)`。`validate_registration_facts` 验证闭合 schema、该 digest、目标 `EffectiveActionDescriptor.manifest_digest` 和请求 workload 绑定；它不代替 FenceResponse/FenceAttestation 验签、策略判断或资源 ACL。

错误分类稳定为 `ContractError.error_code`：schema、未知/缺失状态、额外字段和绑定参数语法错误为 `invalid_request`；语法合法的对象 digest、manifest digest 或 workload 绑定不符为 `integrity_error`；执行模式下任一非 ACTIVE 状态为 `forbidden`。拒绝路径不返回部分 canonical/digest 投影，也不产生业务写入、Grant/Permit、成功审计或外部发送。

Contract 保持 `1.0` 与 `min_reader_minor=0`；本切片没有新增 feature、minor、状态映射或兼容层。显式 `manifest_revision`/workload `revision` 仅参与既有语法与摘要验证，`registration_revision` 首值、并发和恢复分配仍未定义。

## Principal、Execution、ActorAssertion 与 Delegation

公共入口导出身份领域根类型和以下 API：

```text
principal_context_digest / execution_context_digest / field_projection_digest
external_subject_digest / actor_assertion_digest
validate_actor_context / verify_actor_assertion
delegation_grant_digest / delegation_chain_digest / validate_delegation_chain
```

- `principal_digest` 覆盖完整 `PrincipalContext`（含 schema/contract_version），只表示稳定主体。session、delegation、角色绑定、请求 evidence 或当前撤销状态变化不得改变它。
- `ExecutionContext` 必须包含 schema/contract_version、principal digest、session、delegation、assertion reference、identity revision/epoch 和 extensions；摘要覆盖完整 preimage，不能用子集。
- `verify_actor_assertion` 先用 protected header 的 kid/issuer 从调用方提供的本地 key view 取 key，再验签、校验 canonical body，并以实际 issuer、实际 key 的 RFC 7638 thumbprint 和重算 assertion digest 单向生成 reference、完整 ExecutionContext 与 ActorContext。payload 原文不能反过来选择信任根。
- `ActorAssertion` 只携带 `issuer` 与一份 `AssertionActorContext{principal,execution_facts}`；不携带 assertion reference/digest、execution digest、顶层 session/delegation 副本或原始 token/cookie/bearer。
- `CALLER_ONLY` 使用 null assertion reference，因此 `sign_actor_assertion`、`actor_assertion_digest` 和 `verify_actor_assertion` 均拒绝把 CALLER_ONLY 包装成 ActorAssertion。
- extensions/evidence_extensions 内数组保持原序；只有规范声明的外部无序集合才排序去重。`ExternalSubject` 拒绝 bearer、JWT 或私钥等原始凭证；空 `FieldProjection{fields:[]}` 是合法 deny-all 值。
- `validate_delegation_chain` 验证 proof 签名与 issuer、root→leaf 顺序、chain digest、当前外部 states、grantor/delegate 成对 binding、tenant/caller、end-user、audience、时间窗口、深度、action/resource/字段投影、PolicyExpr resource constraints、DataScope/digest 和撤销。根节点的 grantor 与 delegate binding 必须同时存在，且 actor kind 与 end-user binding digest 一致；null/null 继续合法，非空约束只能是父级等值或 `AND[parent,extra]`。
- 每个非根 grant 的全部 proofs 还必须由 parent `delegate_workload_id` 对应的 workload 签发；同一 signer principal 更换 workload、issuer 或 key 不能绕过该绑定。
- 所有拒绝路径不返回部分 canonical/digest 派生结果，也不产生业务写入、Grant/Permit、成功审计或外部发送。

运行时验证只接受调用方提供的本地 actor/proof key view。测试和示例中的 `test_only` key fixture 只是 L0 材料，不是生产 TrustBundle；真实 JWKS/TrustBundle、bootstrap、key 轮换与当前撤销事实由后续 FS/FP 交付。

## Context Envelope、请求绑定、重放与异步恢复

公共入口导出 `ContextEnvelope`、`AsyncContextRecord`、`AuthorizationScope`、`ResourceFacts`、`ActionInvocation`、`RequestBinding` 和 `SemanticHeaders` 生成类型，以及以下运行 API：

```text
sign_context_envelope / verify_context_envelope
VerifiedAuthorizationScope / validate_action_invocation
validate_authorization_scope / attenuate_authorization_scope
validate_resource_facts
HTTPBody / normalize_semantic_headers / build_request_binding / verify_request_binding
ReplayGuard / InMemoryReplayStore / InMemoryNonceStore
sign_async_context_record / verify_async_context_record / restore_async_context_record
```

- Context Envelope 是绑定已验证 ActorContext、权威 AuthorizationScope、RequestBinding 和精确 EffectiveActionDescriptor 的 Compact Ed25519 JWS。签名 payload 必须是 RFC 8785 canonical bytes；原始 JWS bytes 单独计算 `raw_envelope_digest`，续链只能引用该原文摘要。`VerifiedContext` 与 `VerifiedAuthorizationScope` 不含实例 snapshot/seal 字段；验证工厂把 canonical bytes、摘要和不可变标量登记到模块内 `WeakKeyDictionary`。Replay、continuation 和 ActionInvocation 只按对象身份读取 registry，并每次解析独立副本；公开值、嵌套值、`object.__setattr__`、反射复制或 `dataclasses.replace` 都不能生成已登记的安全事实。Envelope 不携带 `scope_digest`，也不复制第二套 principal/action 事实。
- AuthorizationScope 的 action/resource/instance/facts、字段投影和 operation/payload digest 都必须与实际 EffectiveActionDescriptor、ResourceDescriptor、ResourceFacts 和请求一致。字段只能机械缩窄；collection 不能替换 instance，derived digest 不能反向生成权限。`verify_context_envelope` 返回的 `verified.scope` 是 `VerifiedAuthorizationScope` provenance seal；`validate_action_invocation` 拒绝裸 dict 或其他自报 scope。`authorization_scope`/`token_id_digest` 只在实际 schema 的精确结构路径放行，extensions 中的同名键和 SemanticHeaders 中的任何 credential/auth/secret 名称仍拒绝。
- `HTTPBody.create` 只接受原始 bytes，并执行 16 MiB 与 `content-type` 最多 256 字符的生成 schema 限制。对象只暴露 `content_type`、`byte_length` 和 `digest`；正文保存在私有存储中，仅供 `build_request_binding`/`verify_request_binding` 校验。RequestBinding 保留 query 顺序和 header 值顺序/重复，规范化 method、scheme/host/默认端口、dot segments 和 content-type；非法 percent encoding、重复 query name、重复 content-type、跨 kebab/snake/camel 命名的 credential/auth/secret header、header/body/content-type 篡改和不安全空值都拒绝。
- Replay owner 精确为 `(iss,aud,jti)`，record 绑定 request binding digest。`LOCAL_READ` 必须消费 jti；调用方不能声明豁免。只有完整已验证的 `PUBLIC_NONSECURITY` action/scope 且身份无 session/delegation/assertion 事实时可从权威 facts 派生免重放。Nonce owner 独立为 `(purpose,nonce)`，不与 jti 混用。
- AsyncContextRecord 是可验签的完整 actor/scope/request digest 事实，不含 `scope_digest` 或原始凭证。`verify_async_context_record` 只验证记录本身；需要 worker 准入时必须调用强制 `current_actor` 的 `restore_async_context_record`。恢复对 session/delegation/assertion 做双向 presence 比较：记录为 null 时当前值也必须 null，非 null 时完整字段必须相等。
- `InMemoryReplayStore` 与 `InMemoryNonceStore` 是单进程 test adapters。测试和示例的 key view 不是生产 TrustBundle；跨进程原子性、故障恢复和持久化属于 UNCOVERED。

## Policy、RBAC、AST 与 DataScope

公共入口从 `foundation_sdk` 导出 S05 类型与以下纯函数：

```text
validate_policy_scope / policy_scope_rank
normalize_policy_expr / validate_policy_expr / evaluate_policy_expr / policy_expr_digest
validate_hook_expression
validate_data_scope / data_scope_digest / compile_data_scope / resolve_data_scope / attenuate_data_scope
policy_source_material / policy_source_digest
policy_composition_material / policy_composition_digest
rbac_input_digest / policy_rbac_inputs_material / policy_rbac_inputs_digest
validate_role_permission / validate_role_definition / validate_role_binding
compile_policy_fragment / policy_fragment_digest / compile_policy_bundle
validate_policy_bundle / evaluate_policy_bundle / validate_policy_head
validate_delegation_constraints / validate_authorization_data_scope
```

- `PolicyScope` 只允许 GLOBAL/TENANT/CALLER 条件组，`scope_key` 必须由 Foundation 规范生成；bundle 只合成目标 scope 适用的 GLOBAL、tenant、caller 输入，依赖、role/binding/permission/source 元数据跨 scope 即拒绝。
- RBAC 编译固定 compiler owner/version/revision，包含未生效输入的完整 input digest，过滤非 ACTIVE/时间窗外 role/binding，并为每个有效 `RoleBinding × RolePermission` 生成稳定规则。合成顺序固定为 `GLOBAL→TENANT→CALLER`。
- `PolicyExpr` 使用闭合白名单和类型规则；`AND`/`OR` 参数在发布和求值前按 JCS 规范化。发布和运行都执行节点、深度、fanout、字符串、序列化、属性和指令预算；未知算子/字段、`ALL`、额外 normalization、null 比较或超限均 fail-closed。
- `DataScope` 是 PolicyExpr 的受限子集。业务必须先校验 mapping digest、字段/类型/feature、预算与 digest，再在分页、计数、聚合、排序、导出或逐条读取前编译；编译失败时不得发查询或降级为不过滤。
- `PolicyDecision` 固定 DENY 优先，`APPROVAL_REQUIRED` 不算 ALLOW，求值错误和无规则均为 DENY。`PolicyHead` 绑定 compiler provenance、依赖、composition 与内容摘要，同 revision 不同 digest、回退、缺口和检查点不一致均拒绝。
- `HookDescriptor.expression` 同时接受 legacy `{operator:"TRUE"}` 和完整 PolicyExpr。DelegationGrant/AuthorizationScope 的 DataScope 与 digest 必须 null/null 或同时非空且摘要一致。
- 第 1 轮独立审查后的附加门禁：validate/decision 重算 DIRECT source digest；拒绝冲突 RBAC input；集合按 RFC 8785 canonical bytes 排序；`rbac_inputs` 逐项绑定 dependency scope/digest；常规验证重算 manifest set；从内容推导并拒绝未知 feature；PolicyHead 保持同 scope 与非降级 compiler provenance；RBAC 编译要求显式有效时间；运行期拒绝非规范 AST；selector 对 null tenant 稳定 DENY；无序 feature 先规范化且 compile input 保持闭合；dispatcher 缺字段稳定映射 `invalid_request`。
- 第 3 轮进一步固定：`STRING_SET` 使用完整元素的 JCS bytes 排序，逆序输入在 canonical/digest 前规范化，AND/OR 仍严格 canonical；DataScope `required_features` 从实际 source、算子和字段映射精确推导；fragment 重复 identity 拒绝；inactive binding 只进入历史 RBAC digest，不解析 stale revision；`PolicyCompileInput` 同时要求 `resource_attribute_types` URN 数组与 `resource_attribute_type_map` name→type 映射，并由 Schema 与 Contract 双重闭合。

## Descriptor 公共 API

既有 `validate_descriptor`、`descriptor_digest`、`canonicalize`、`parse_json`、`check_compatibility`、`map_error` 以及 workload JWS 签名/验签 API 保持可用。JWS 测试信任视图只用于 golden vectors，不是生产 TrustBundle 或 bootstrap。

## 示例与 L0 探针

Manifest 示例展示完整声明、幂等提交、ManifestSet、审批提升、申请双摘要、URN 和 namespace：

```bash
uv run --project sdks/python --frozen python sdks/python/examples/manifest.py
```

同一示例作为 Manifest 的 L0 probe，不读取向量的 `expected` 作为执行 oracle：

```bash
uv run --project sdks/python --frozen python sdks/python/examples/manifest.py \
  --catalog contract/generated/catalog.json \
  --vector contract/generated/vectors/manifest.json
```

RegistrationFacts 示例继续遍历 Manifest 四态，展示四态可读、仅 ACTIVE 可执行：

```bash
uv run --project sdks/python --frozen python sdks/python/examples/registration-facts.py
```

同一示例提供仅供 L0 的探针模式：

```bash
uv run --project sdks/python --frozen python sdks/python/examples/registration-facts.py \
  --catalog contract/generated/catalog.json \
  --vector contract/generated/vectors/registration-facts.json
```

探针只通过上述公共 API 执行 `registration_facts_read`/`registration_facts_execute`，输出 `vector_id/canonical_hex/digest/accepted/error_code` 五字段数组；它不读取 `expected` 作为执行 oracle，拒绝时 canonical/digest 为 null。示例和探针不是生产 RegistrationFacts 组件。

身份示例生成临时 Ed25519 测试 key，展示验签后 assertion reference、完整 execution/ActorContext 和摘要；不会把私钥写入仓库或输出：

```bash
uv run --project sdks/python --frozen python sdks/python/examples/identity-context.py
```

同一示例执行全部身份向量的 L0 探针：

```bash
uv run --project sdks/python --frozen python sdks/python/examples/identity-context.py \
  --catalog contract/generated/catalog.json \
  --vector contract/generated/vectors/identity-context.json
```

上下文示例生成临时 Ed25519 测试 key，串联 ActorContext、scope/resource/request、ActionInvocation、LOCAL_READ replay、AsyncContextRecord 恢复和 worker 续链，并显式证明重复 jti 被拒绝：

```bash
uv run --project sdks/python --frozen python sdks/python/examples/context-envelope.py
```

同一示例执行全部上下文向量的 L0 探针，不读取 `expected` 控制计算：

```bash
uv run --project sdks/python --frozen python sdks/python/examples/context-envelope.py \
  --catalog contract/generated/catalog.json \
  --vector contract/generated/vectors/context-envelope.json
```

Policy 示例展示 RBAC 合成、DENY 优先、Evaluation ERROR→DENY、DataScope query plan、legacy TRUE 与完整 PolicyExpr 的共存：

```bash
uv run --project sdks/python --frozen python sdks/python/examples/policy.py
```

同一示例可以执行全部 92 条 Policy 向量：

```bash
uv run --project sdks/python --frozen python sdks/python/examples/policy.py \
  --catalog contract/generated/catalog.json \
  --vector contract/generated/vectors/policy.json
```

## 验证与未覆盖边界

```bash
uv run --project sdks/python --frozen pytest sdks/python/tests
```

真实 Policy 服务、持久策略 DB/cache、在线发布接口、真实业务 DataScope 数据源/SQL 执行器、真实 IdP/Keycloak、Manifest 接受/激活服务、RegistrationFacts 服务、Fence/Core、生产 Trust/Snapshot 材料、注册 revision 分配、完整本地 PEP、Fence、Approval/Permit、HTTP/MCP/WebSocket 生产服务与真实传输、持久 Replay/Nonce、Async worker 调度、真实 Postgres/Collector、Event/Audit/Usage、L2/L3 互操作和生产准入仍为 UNCOVERED。S05 只证明 Policy/RBAC/AST/DataScope 与既有 Context 契约的 Python 行为、制品和 L0 向量。
