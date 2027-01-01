# Foundation Python SDK（Contract 1.0 S01–S08 slice）

本包提供 Python 3.12 的生成类型、JCS/摘要、Manifest/Resource/Action/URN、RegistrationFacts、Principal/Execution/ActorAssertion/Delegation，以及 ContextEnvelope、AuthorizationScope、ActionInvocation、RequestBinding、Replay/Nonce 与 AsyncContextRecord 语义。FS-02 切片（T13）在其上提供进程内 `IdentityVerifier`（显式有界 OIDC RS256/JWKS + 注入 mapping + ActorAssertion）、`ContextFactory`（create/verify/attenuate）与经 `ReplayStore` port 的异步持久 `ReplayGuard`。当前不是完整 SDK GA，不包含真实 IdP/Core、生产 TrustBundle、生产持久 replay、生产 KMS/HSM 或本地 PEP。

当前 catalog 包含 109 份 JSON Schema、123 个 artifacts；13 个向量制品由 12 个可运行文件（619 条，166 accepted / 453 rejected）和 1 个 Policy inventory（92 条，32 accepted / 60 rejected）组成。

- Machine identity：`sha256:a36bd137eac6e9ec0f1c249a6e38bc86030c9099acacd730666c8dfd34fbc9e3`
- Generation profile digest：`sha256:eae6266e15837ab6234aaa6108087a73657cd670247e2174907f9f6ea98ae45d`
- Catalog file SHA-256：`f46f2483944267e63d5a074e6941e576f4aafdbbe19b61e30a5d73ed8b8411ff`
- Identity vector file SHA-256（`contract/generated/vectors/identity-context.json`）：`0b994fb675da072efebc73c0be35adb6092de762b10556f8204a87789ae5b393`
- Context vector file SHA-256（`contract/generated/vectors/context-envelope.json`）：`e1da76e16a9b9cdceda5400fc18d55448bbfb20c532f2d562fda8a4b18efd8e2`
- Python generator：`0.6.0`；契约 catalog/schema/vector：`0.10.0`

## 安装与生成

在仓库根目录使用锁文件创建开发环境：

```bash
uv sync --project sdks/python --frozen
uv run --project sdks/python --frozen foundation-sdk-generate \
  --catalog contract/generated/catalog.json
uv run --project sdks/python --frozen foundation-sdk-generate \
  --catalog contract/generated/catalog.json --check
```

线类型只能从上述 catalog 的 structured `machine_identity`、`generation_profile` 与逐文件 artifact hashes 绑定的 109 份 JSON Schema 生成；生成器不读取 Wire prose 或原始整文摘要。Python generator 在写出任何输出前拒绝退休 `catalog_digest`、`catalog.source.sha256` 形状，并递归遍历 catalog/schema 的对象与数组节点，拒绝任意层级 `x-catalog-digest`；失败时输出目录不存在或为空，合法 machine identity、generation profile 与逐文件 artifact `sha256` 仍是唯一权威。唯一公共入口 `foundation_sdk.execute_policy_operation(raw_bytes)` 从 catalog 的 `policy_operation_registry.stage_allowlists["S05-06"]` 精确派生累计十八项：S05-02 的 `data_scope_compile`、`data_scope_digest`、`data_scope_validate`、`hook_expression_validate`、`policy_expr_validate`、`policy_scope_validate`，S05-03 新增的 `policy_source_digest`、`policy_composition_digest`、`policy_rbac_inputs_digest`、`policy_rbac_compile`，S05-04 新增的 `policy_fragment_digest`、`policy_bundle_compile`、`policy_bundle_self_validate`、`policy_bundle_provenance_validate`，以及 S05-05 新增的 `authorization_data_scope_validate`、`delegation_constraints_validate`、`policy_decision`、`policy_head_validate`。operation 同名函数保持模块私有，不从 package root 导出；旧 alias（含 `policy_bundle_validate`）与任何第 19 个路由一律无 route、stub、wrapper 或 fallback，`future_operation_count=0`。92 条 Policy vectors 仍只作 inventory；S05-02 的 85 条、S05-03 的 85 条、S05-04 的 85 条与 S05-05 的 59 条 runnable cases（合计 314 条）由 conformance runner 单独执行，fixture 索引为 534 条，预算 case 为 16 条，其中 accepted expected 由 conformance 内独立的 reference evaluator 从 raw bytes 推导并与三端结果深比较。`examples/policy.py` 演示 S05-03/S05-04/S05-05 十二个新 operation 的 raw-byte 调用与 digest/proof 结果。S05-04 的四个 operation 共用同一 raw-byte dispatcher、聚合预算与错误优先级：`policy_fragment_digest` 对规范化后的 `{scope,policy_revision,rules,effective_actions}` 以 `omni.foundation.policy-fragment.v1` 摘要；`policy_bundle_compile` 要求 fragments、policy_dependencies 与 rbac_inputs 一一对应且 fragment/dependency/per-scope rbac_input digest 精确一致，descriptor 在合并前重算自身 digest，输出 bundle 的 `content_digest` 以 `omni.foundation.policy-bundle.v1` 对去除 `content_digest/content_signatures` 的完整 bundle 计算；`policy_bundle_self_validate` 只接收 bundle，在 descriptor digest 复算前对 `effective_actions` 的逐字节相同重复返回 `invalid_request`，同一 action identity 的不同 canonical body 继续返回 `integrity_error`，成功结果固定 `proof_kind="SELF_ONLY"`、`provenance_proof=null`、digest 为 content digest；`policy_bundle_provenance_validate` 接收完整 PolicyBundleValidationContext，成功结果 `proof_kind="PROVENANCE"` 并携带完整 `PolicyProvenanceProof`，其 `proof_digest` 以 `omni.foundation.policy-provenance-proof.v1` 域覆盖 proof 去 digest 的 body。self 与 provenance 结果类型互斥，均不输出 ALLOW、Grant、Permit 或执行证明；`effective_now` 只属于 compile 与 provenance validate（缺失 `invalid_request`，过期或等号边界 `snapshot_stale`）。feature 名称以 generated catalog.features 为唯一权威：未知名称在任何语义求值前为 `invalid_request`；generated `catalog.features` 当前为 `approval-grant-v1`、`policy-ast-v1`、`policy-rbac-v1`、`resource-attributes-v1`、`resource-instance-digest-v1`，`required_features`/`available_features` 的每项都必须属于该集合，SDK 不维护私有 feature allowlist，未知 feature 在任何 source/type-map/digest 关系工作之前返回 `invalid_request`。规则的 `required_features` 还必须与按规则语义推导的集合精确相等：`ROLE_BINDING` 规则推导出 `policy-rbac-v1`，`conditions` 或 `data_scope` 不为 null 时再加入 `policy-ast-v1`；三端 S05-03 编译器与 S05-04 闭合检查现共用同一规则来源推导，为 `ROLE_BINDING` 合并 markers、DataScope `required_features` 以及 `conditions`/`data_scope.expression` 中 `RESOURCE_ATTRIBUTE`/`RESOURCE_INSTANCE` 推导出的来源 feature，去重并排序，因此 `policy_rbac_compile` 产出的规则可以通过 S05-04 的闭合检查；`DIRECT` 规则不推导这两个 marker，声明任一项即破坏闭合。

`_generated` 导出 `MACHINE_IDENTITY`、`GENERATION_PROFILE`、两者各自 digest、`PYTHON_GENERATOR_VERSION="0.6.0"` 与 artifact hashes；不提供 `CATALOG_DIGEST` 旧常量或兼容别名。

S05-05 的四个 operation 共用同一 raw-byte dispatcher、聚合预算与错误优先级，Python 端与 Contract、TypeScript 逐结果一致。`authorization_data_scope_validate` 的跨对象关系失败为 rank 6 `integrity_error`（不返回 `context_mismatch`），freshness 低于 effective category 或 `CRITICAL_APPROVAL` 缺少 `approval_required` 为 rank 11 `forbidden`；它与既有 ContextEnvelope 同类输入的错误码差异是新 operation 的 registry 语义，不是兼容层。`delegation_constraints_validate` 按 D1-A 比较四个参与表达式（`data_scope.expression`、`parent_data_scope.expression`、非 null `resource_constraints`、非 null `parent_resource_constraints`）的属性引用名并集：missing 为 rank 3–5 `invalid_request`，extra 为 rank 6 `integrity_error` 且先于 rank 7 与 rank 8；可选时间窗 `not_before`/`expires_at` 在 `effective_now` 落在窗口外或等于 `expires_at` 时为 rank 10 `snapshot_stale`。`policy_decision` 要求声明 feature 覆盖派生 feature（缺项 rank 8 `integrity_error`）、`rule.data_scope.policy_revision` 等于 `bundle.policy_revision`（否则 rank 9 `revision_conflict`）、多条命中 ALLOW 的 `field_projection` 取交集，并按 D3-B 在预算超限时停止继续求值但仍以已收集匹配完成 rank 11 判定（扩大为 `forbidden`，否则 rank 12 `RUNTIME_EVALUATION_ERROR` 的 `DENY`）；Wire §7.3 的边界是不产生部分 ALLOW、不为给出 allow 而截断表达式，rank 11 使用已收集匹配不属于「跳过规则以返回部分结果」。`policy_head_validate` 采用「同 revision 全等幂等，否则严格 +1」，回退或跳级为 rank 9 `revision_conflict`。D2-C work units 中 `policy_head_validate` 的 `rule_count`/`effective_action_count` 取 bundle 存在时的数组长度（否则 0），`relation_edge_count` 只计 `value`、`previous` 与 `checkpoint` 的 dependencies，不单独计入 `bundle.policy_dependencies`；authorization 与 delegation 的三项均为 0。

`foundation_sdk.contract.parse_json` 与 Contract owner 使用同一 raw JSON 前置边界：重复键、非法 UTF-8/Unicode、NaN/Infinity 和绝对值超过 RFC 8785 safe integer `9007199254740991` 的整数 token 直接返回 `invalid_request`，不等待后续 schema 或 canonicalization；通用 JCS 解析器保持历史向量行为。Policy dispatcher 在此之上按解析后的 IEEE-754 double 判定：非有限或绝对值超过 `9007199254740991` 的任何数字（含小数与指数拼写）以及 leading UTF-8 BOM 都在 schema 前返回 `invalid_request`。

## Policy AST 与 DataScope

`execute_policy_operation(raw_bytes)` 只接收原始 UTF-8 bytes，返回 generated `PolicyOperationResult` 闭结果。成功返回 schema 规定的 JCS `canonical_hex` 和 digest；`data_scope_validate` 必须携带始终存在的 `resource_attribute_type_map`，其 key 集精确等于表达式引用的 `RESOURCE_ATTRIBUTE.name`，无资源属性时为空对象。接受结果 `suppressed_effects=[]`；拒绝结果 canonical/digest/proof/decision 全空、`matched_rule_ids=[]`、固定五项 suppressed effects，实际 `side_effects=[]`。当 raw 拒绝路径无法可靠确定 operation identity（非法 UTF-8、leading BOM、首个顶层 `operation` 非 string、畸形值无法跳过），或 identity 不在 operation inventory 时，结果为 generated `unknown` 哨兵：`operation="unknown"`、仅 `invalid_request`、其余字段全空、五项 suppressed effects；它不 route、不执行任何语义，每个 public 结果都直接满足 generated `PolicyOperationResult`。

PolicyExpr 接受闭合算子/来源/类型组合，限制 256 nodes、depth 16、fanout 64、64 个属性引用、65,536 canonical bytes、4,096 instructions 和 10 ms local deadline；DataScope 限制 128/8/32/32/32,768/2,048 instructions/10 ms。每条 operator 计入 2 加参数数，每个 ATTR/标量 LITERAL 计入 1，STRING_SET 另计其元素数；局部 deadline 覆盖 normalization、类型推断和结构遍历，compile 还覆盖映射关系与 plan 派生。`AND`/`OR` 的每个参数先递归规范化，再以规范化副本的完整 canonical JCS bytes 作为排序与唯一性依据；调用方必须已按该键升序且唯一。接收方验证并拒绝未排序、重复、额外标记、未知或非法结构，不自动重排或去重。`STRING_SET` 是无序集合，规范化时按完整元素 canonical bytes 排序，重复或非字符串仍拒绝。全局 1,048,576 bytes、8,192 nodes、16,384 work units 和 50 ms aggregate deadline 使用 public wrapper 的真实 monotonic clock，覆盖 parse、schema、语义和成功返回前最终检查。

`policy_expr_validate` 与 `hook_expression_validate` 没有 type map；其中 `RESOURCE_ATTRIBUTE.name` 作为受限未绑定操作数，按算子的 generated signature table 逐槽位枚举兼容签名，仅当恰好一个签名兼容时接受（`IN(unbound,unbound)` 接受，`CONTAINS(unbound,STRING)` 与 `EQ(unbound,unbound)` 因二义拒绝）。普通类型 mismatch 仍拒绝。

可执行示例只通过 package root dispatcher 展示累计十八项 accepted 操作，并逐个断言 missing、unused 和 expression/type mismatch 三种 `resource_attribute_type_map` 负例，以及 S05-05 四个 operation 的 accepted 结果、decision 的 `ALLOW`/`matched_rule_ids` 与 head 转移 digest：

```bash
uv run --project sdks/python --frozen python sdks/python/examples/policy.py
```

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
- `validate_delegation_chain` 验证 proof 签名与 issuer、root→leaf 顺序、chain digest、当前外部 states、grantor/delegate 成对 binding、tenant/caller、end-user、audience、时间窗口、深度、action/resource/字段投影和撤销。根节点的 grantor 与 delegate binding 必须同时存在，且 actor kind 与 end-user binding digest 一致。S03 结构化表达可验证的缩权；完整 PolicyExpr/DataScope 缩权留给 S05，当前为 null-only。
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

> 注：上述 `ReplayGuard` 是 S04 同步 L0 test adapter；FS-02 异步持久 `ReplayGuard` 仅在 `foundation_sdk.runtime` 导出，见下节 FS-02。

- Context Envelope 是绑定已验证 ActorContext、权威 AuthorizationScope、RequestBinding 和精确 EffectiveActionDescriptor 的 Compact Ed25519 JWS。签名 payload 必须是 RFC 8785 canonical bytes；原始 JWS bytes 单独计算 `raw_envelope_digest`，续链只能引用该原文摘要。`VerifiedContext` 与 `VerifiedAuthorizationScope` 不含实例 snapshot/seal 字段；验证工厂把 canonical bytes、摘要和不可变标量登记到模块内 `WeakKeyDictionary`。Replay、continuation 和 ActionInvocation 只按对象身份读取 registry，并每次解析独立副本；公开值、嵌套值、`object.__setattr__`、反射复制或 `dataclasses.replace` 都不能生成已登记的安全事实。Envelope 不携带 `scope_digest`，也不复制第二套 principal/action 事实。
- AuthorizationScope 的 action/resource/instance/facts、字段投影和 operation/payload digest 都必须与实际 EffectiveActionDescriptor、ResourceDescriptor、ResourceFacts 和请求一致。字段只能机械缩窄；collection 不能替换 instance，derived digest 不能反向生成权限。`verify_context_envelope` 返回的 `verified.scope` 是 `VerifiedAuthorizationScope` provenance seal；`validate_action_invocation` 拒绝裸 dict 或其他自报 scope。`authorization_scope`/`token_id_digest` 只在实际 schema 的精确结构路径放行，extensions 中的同名键和 SemanticHeaders 中的任何 credential/auth/secret 名称仍拒绝。
- `HTTPBody.create` 只接受原始 bytes，并执行 16 MiB 与 `content-type` 最多 256 字符的生成 schema 限制。对象只暴露 `content_type`、`byte_length` 和 `digest`；正文保存在私有存储中，仅供 `build_request_binding`/`verify_request_binding` 校验。RequestBinding 保留 query 顺序和 header 值顺序/重复，规范化 method、scheme/host/默认端口、dot segments 和 content-type；非法 percent encoding、重复 query name、重复 content-type、跨 kebab/snake/camel 命名的 credential/auth/secret header、header/body/content-type 篡改和不安全空值都拒绝。
- Replay owner 精确为 `(iss,aud,jti)`，record 绑定 request binding digest。`LOCAL_READ` 必须消费 jti；调用方不能声明豁免。只有完整已验证的 `PUBLIC_NONSECURITY` action/scope 且身份无 session/delegation/assertion 事实时可从权威 facts 派生免重放。Nonce owner 独立为 `(purpose,nonce)`，不与 jti 混用。
- AsyncContextRecord 是可验签的完整 actor/scope/request digest 事实，不含 `scope_digest` 或原始凭证。`verify_async_context_record` 只验证记录本身；需要 worker 准入时必须调用强制 `current_actor` 的 `restore_async_context_record`。恢复对 session/delegation/assertion 做双向 presence 比较：记录为 null 时当前值也必须 null，非 null 时完整字段必须相等。
- `InMemoryReplayStore` 与 `InMemoryNonceStore` 是单进程 test adapters。测试和示例的 key view 不是生产 TrustBundle；跨进程原子性、故障恢复和持久化属于 UNCOVERED。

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


## Trust / Identity / Registration / Snapshot（S06）

`foundation_sdk.snapshot` 与 Contract 同一冻结契约，提供 `validate_trust_bundle`、`validate_bootstrap_pin`、`verify_root_rotation`、`match_org_unit`、`validate_identity_snapshot`、`validate_revocation`、`apply_revocation_page`、`registration_coverage_digest`、`validate_registration_snapshot`、`snapshot_content_digest`、`validate_snapshot_head`、`validate_policy_attestation`、`load_snapshot` 与统一派发 `execute_snapshot_operation`（16 个 operation），均经包根导出。`validate_trust_bundle`、`validate_bootstrap_pin`、`validate_identity_snapshot`、`validate_revocation`、`apply_revocation_page`、`validate_registration_snapshot`、`validate_snapshot_head`、`validate_policy_attestation` 与 `load_snapshot` 在结构、摘要和关系检查后，使用 TrustBundle 内的 ACTIVE key 执行真实 Ed25519 验签；policy-attestation 只接受 `ATTESTATION` 用途 key（与内容签名、fence key 分离）。`verify_root_rotation` 使用调用方提供的公钥验证 possession 与 approval JWS，不加载 TrustBundle。`match_org_unit`、`registration_coverage_digest`、`snapshot_content_digest` 与 `component_digests` 是纯选择器或摘要辅助，不读取 TrustBundle、不执行 Ed25519 验签，其结果不构成认证材料；`execute_snapshot_operation` 按 operation 返回对应结果。

- 自包含 `BootstrapTrustPin` 必须同时带齐 `root_id`、`public_key_jwk`、`root_digest`、`public_key_thumbprint`、`min_root_revision`、`trust_domain`；digest-only、缺 JWK、缺 thumbprint 为 `invalid_request`；自签根、未知根、fixture 根与无持有证明的轮换为 `unauthenticated`；`root_revision` 低于下限为 `revision_conflict`。
- `match_org_unit` 同时要求 membership 与 `OrgUnitRecord` 为 ACTIVE、同 tenant 且在 `effective_now` 窗口内；禁用/缺失/跨 tenant/过期均返回 `forbidden`。它使用 Wire 1.3 已登记的 `omni.foundation.org-unit-record.v1` 对匹配到的完整 `OrgUnitRecord` 计算摘要，不作为线对象自身 digest，也不得替换其他对象域。
- `apply_revocation_page` 校验 page digest、scope、条目连续性与签名；`from_cursor` 是首条返回 entry 自身 cursor（inclusive start），genesis 页从 sequence 1 开始，首条 `previous_cursor` 按序列规则为 null 或前一条 cursor，空页 `next_cursor=from_cursor`；`gap: true` 或跳号为 `revocation_gap`，同序号不同 digest 为 `integrity_error`，空页位置不符为 `cursor_stale`；幂等重放返回本地最高游标。
- `validate_registration_snapshot` 按 `policy_bundle` 引用的 Manifest digest、请求 workload 与 view 制品 digest 重算所需主体集合并与 coverage 逐项比对；缺失、多余、重复条目或丢失 REVOKED tombstone 均为 `integrity_error`。
- `validate_policy_attestation` 绑定 `request_id`/`workload_id`/`nonce`/`request_digest`、五项 `component_digests` 与 `SnapshotContent`；未来 `issued_at`、`age >= max_stale_ms`、超 `valid_until`、同 revision 复用旧 `attestation_id` 或 `issued_at` 不前进均为 `snapshot_stale`。
- `validate_revocation` 对每个有效签名记录执行固定 5000ms 的时间关系：`effective_at <= recorded_at + 5000ms` 接受，`effective_at > recorded_at + 5000ms` 统一为 `integrity_error`；该窗口不是调用方参数。
- `load_snapshot` 冷启动在完整 RegistrationSnapshot 下允许 `gap: true` 截断尾页（当前状态以 RegistrationSnapshot 为准）；暖启动遇 gap 为 `revocation_gap`；进程无当前 monotonic anchor（离线重启）为 `snapshot_stale`，不得 ready。

- `load_snapshot` 先验证外部 TrustBundle 与 `SnapshotContent.trust_bundle` 规范相等，再验签 attestation/head/identity/registration，并绑定 attestation head、执行 S05 PolicyBundle 自校验与 Manifest descriptor digest 重算；`validate_revocation` 对 CONTENT JWS 做真实 Ed25519 验签；`apply_revocation_page` 在页跨过本地最高位置时仍比较对应 digest。

可执行示例与 L0 探针：

```bash
uv run --project sdks/python --frozen python sdks/python/examples/snapshot.py
uv run --project sdks/python --frozen python sdks/python/examples/snapshot.py --catalog contract/generated/catalog.json --vector contract/generated/vectors/snapshot.json
```

示例用运行时生成的 test-only 临时 Ed25519 密钥构造完整快照并驱动全部验签入口；探针输出闭合投影（8 个签名类 operation 含 `verified_kid`，`revocation_page_apply` 含 `next_cursor`）。真实 bootstrap、fresh 在线 attestation、生产 KMS、Fence（S07）、HTTP/Event/Audit/Usage（S08）与完整 L2/L3 仍为 **UNCOVERED**。

## Runtime、root pin 与 ports（FS-01 / T11）

`foundation_sdk` 包根可按名导入 `SdkConfig`、`BootstrapTrustPin`、`FoundationSdk`、`Runtime`、`RuntimeState`、`HealthSnapshot`、`CapabilitySet`、`AnchoredClock` 以及 T11 ports。该层只负责进程内配置交叉校验、完整 pin 的本地结构校验、effective time、六状态机、在线材料边界与关闭生命周期；它不提供真实 Core、IdP、持久数据库、KMS 或 HTTP 客户端的生产默认实现。

### 安装与显式配置

冻结环境与运行依赖：

```bash
uv sync --project sdks/python --frozen
```

`SdkConfig` 必须由调用方显式提供 service/workload 身份、Manifest 原始字节与来源 revision、三个 Core endpoint、Contract 1.0、required capabilities、受限 signing purposes、`trust_domain`、六字段 root pin、`min_trust_revision`、`trust_epoch`、Clock、`KeyProvider`、`SnapshotStore`、`ReplayStore`、`HttpTransport`、FS-02/FS-03 在线 `BootstrapAuthority`、HTTP 限额和有界运行限额。构造函数不补端口、不回落测试根、自签根、insecure HTTP 或内存 ReplayStore。

`min_root_revision` 使用冻结 Wire Contract 的 canonical 无符号十进制字符串；`min_trust_revision` 与 `trust_epoch` 是 SDK 配置中的非负整数，两者属于不同层级，不能互相替代。Manifest 在构造配置时经既有 `validate_manifest` 校验，`workload_id`、`service_id`、revision、Contract 版本与 required capabilities 必须和配置一致。

完整 `BootstrapTrustPin` 必须且只能包含六个字段：`trust_domain`、`root_id`、`min_root_revision`、`root_digest`、`public_key_jwk`、`public_key_thumbprint`。本地构造时立即校验 Ed25519 JWK、RFC 7638 thumbprint、ID、revision 与 digest 形状；digest-only、缺 JWK/thumbprint 或 thumbprint 不一致均 fail-closed。在线 TrustBundle 和 root rotation 的完整验证由 `verify_bootstrap_pin(...)` 复用既有 snapshot 验签助手，或由注入的 `BootstrapAuthority` 完成后返回可核对的 pin 绑定事实。

```python
from datetime import timedelta
from foundation_sdk import BootstrapTrustPin, FoundationSdk, SdkConfig

pin = BootstrapTrustPin.from_mapping({
    "trust_domain": "trust_prod",
    "root_id": "root_prod",
    "min_root_revision": "3",
    "root_digest": "sha256:<64 lowercase hex>",
    "public_key_jwk": {"kty": "OKP", "crv": "Ed25519", "x": "<43-char public x>"},
    "public_key_thumbprint": "<43-char RFC 7638 thumbprint>",
})

config = SdkConfig(...)  # 全部必填端口与限额由生产装配显式注入
runtime = await FoundationSdk.bootstrap(config)
try:
    health = runtime.health()
    capabilities = runtime.capabilities()
finally:
    await runtime.close(timedelta(seconds=5))
```

JWK 的实际 `crv` 必须是 `Ed25519`；上面的示例代码只标记字段形状，生产代码必须传入真实公钥。示例不会生成或保存私钥。

### 六状态与在线启动

公开状态为 `EMPTY`、`BOOTSTRAPPING`、`READY`、`DEGRADED`、`STALE`、`BLOCKED`。`Runtime(config)` 从不发 I/O 的 `EMPTY` 开始；`FoundationSdk.bootstrap(config)` 只有在完整在线 bootstrap 通过后才返回 Runtime，失败会抛出带不可执行健康快照的 `RuntimeBootstrapError`。

`BootstrapAuthority` 是留给 FS-02/FS-03 的窄在线边界：它必须访问在线 Core、验证 root pin/rotation、当前 Manifest、完整快照与本次新签 attestation，并回显每次新的 request ID/nonce。Runtime 再核对 response 不选择 root、trust domain、revision/epoch、Manifest digest、required capabilities、时间窗口、水位和 attestation 唯一性。没有注入实现、实现超时或仅有持久材料时不会进入 READY；重启后即使 `SnapshotStore` 有文件，也仍必须重新在线 bootstrap。

`Runtime.capabilities()` 只发布 SDK 实际实现、Contract 1.0 接受、当前 Manifest required、配置 required 与 Core 返回能力的交集。Core 多报的未知、未实现或未被 Manifest 要求的能力不得进入 `CapabilitySet`；任一必需能力未实现或缺失时 bootstrap/刷新进入 `BLOCKED` 并清空 capabilities。

状态迁移由 Runtime 单一控制点串行提交：

| 当前状态 | 合法后续状态 |
|---|---|
| `EMPTY` | `BOOTSTRAPPING`、`EMPTY` |
| `BOOTSTRAPPING` | `READY`、`STALE`、`BLOCKED`、`EMPTY` |
| `READY` | `DEGRADED`、`STALE`、`BLOCKED`、`EMPTY` |
| `DEGRADED` | `READY`、`STALE`、`BLOCKED`、`EMPTY` |
| `STALE` | `BOOTSTRAPPING`、`BLOCKED`、`EMPTY` |
| `BLOCKED` | `BOOTSTRAPPING`、`EMPTY` |

`READY` 是唯一 readiness=true 状态；`DEGRADED` 保留读诊断但不 aggregate-ready；`STALE`/`BLOCKED` 清空可执行 capabilities。旧 generation 的刷新结果不能覆盖关闭、STALE 或 BLOCKED 等更新状态；非法迁移抛出 `ContractError(error_code="invalid_transition")`。`health()` 与 `capabilities()` 不启动网络、存储、KMS 或后台刷新。

### effective_now 与 freshness

每个接收响应在完整字节到达时由 `AnchoredClock.capture()` 建立进程内 `ReceivedAnchor`，只保存 received wall/monotonic。计算严格使用：

```text
monotonic_elapsed = monotonic_now - received_mono
effective_now = max(observed_effective_now, now_wall, received_wall + monotonic_elapsed)
age_ms = max(0, effective_now - issued_at)
```

monotonic 整数回拨不钳成 0，而是以 `clock_regression` fail-closed；wall 回拨不能续命，wall 前跳会提前失效。每个 anchor 保存已观察的 `effective_now` 高水位；`ensure_fresh` 一旦拒绝该 anchor，后续 wall 回拨与重试都保持拒绝，不能重新放行同一材料。Clock 读取遇到 `OSError`、`RuntimeError` 或 `TimeoutError` 时该 anchor 同样永久失效，即使随后时钟恢复也不能继续用于 `effective_now`、`age_ms` 或刷新。`age_ms >= max_stale_ms` 与 `effective_now >= valid_until` 的等号边界均拒绝。锚点属于当前进程对象，`clear()`、关闭和新进程都不能复用旧锚点。

### Ports 与截止时间

| Port | 约束 |
|---|---|
| `Clock` | 提供 aware `wall_time()` 与整数纳秒 `monotonic()`；时间不能来自请求或响应 |
| `KeyProvider` | `sign`/`public_metadata` 只接受受限 `KeyPurpose`；生产实现由 KMS/HSM 或受控密钥承载，不能签发 token/root |
| `SnapshotStore` | `load` 与原子 `compare_and_save(expected, bundle)`；拒绝水位/head/epoch/digest 回退，只接收调用方已验证的 bundle |
| `ReplayStore` | `consume(namespace, key, binding_digest, ttl)` 返回 `NEW/REPLAY/CONFLICT`；生产实现必须持久、跨实例且原子 |
| `HttpTransport` | `send(request, limits)` 支持 pool/connect/write/read/total 预算、显式 deadline/cancel、请求与响应大小上限；SDK 不自动鉴权或重试 |
| `BootstrapAuthority` | FS-02/FS-03 在线 bootstrap/refresh 验证边界；无内置成功 fallback |

所有异步 port 都显式接收 `Deadline` 与 `Cancellation`。`KeyPurpose` 是封闭枚举，不能通过任意字符串请求 root/token 用途。port 边界用原始纳秒 monotonic 起止样本校验 deadline：后样本小于前样本立即 `clock_regression`，禁止钳制或毫秒 floor；300ms 预算下的 300.999ms 也拒绝。普通 `RuntimeError`、`OSError` 等适配器异常归一化为稳定的 `timeout`/`unavailable`，不会越过状态机让刷新任务静默死亡。`Clock.wall_time()`/`monotonic()` 读取边界执行同一归一：`TimeoutError` 为 `timeout`，其他普通异常为 `unavailable`，既有 `ContractError.error_code` 保持原值，稳定错误不包含底层异常正文。`health()`、`state`、`capabilities()`、显式刷新与后台循环发现这类 Clock 故障时都经同一状态提交点把 `READY`/`DEGRADED` 收敛为 `STALE`、清空 capabilities 并推进 generation；后台每轮只采样一次 effective time，任务自行完成状态提交，不依赖随后调用 `health()`。时钟恢复后不会自动或经 `refresh_now()` 回到 `READY`，只能经新的完整在线 bootstrap 恢复。`call_http_transport`、`consume_replay_once` 与 `sign_with_key_provider` 的 Clock 起点读取使用同一归一，不泄漏适配器正文；`call_http_transport` 另校验 `HttpResponse` 类型、阶段耗时、总 deadline、响应上限和取消；`KeyMetadata`/`Signature` 严格校验闭合 Ed25519 JWK、RFC 7638 thumbprint 与 64 字节签名；`sign_with_key_provider` 在调用前拒绝未授权 purpose；`consume_replay_once` 只放行 `NEW`，对 `REPLAY`、`CONFLICT`、绑定/TTL 错误与存储不可用 fail-closed。`PortBinding(trust_domain, service_id, workload_id)` 必须与配置一致。生产配置要求 `KeyProvider`、`SnapshotStore`、`ReplayStore`、`HttpTransport` 与 `BootstrapAuthority` 声明 `production_backed=true`，SnapshotStore 声明持久与原子 CAS，ReplayStore 声明持久跨实例与原子性；`SdkConfig.for_tests_only(...)` 仅供 tests/conformance。SDK 不提供内存 ReplayStore 默认，也不把环境变量或配置回落解释为生产装配。

### bootstrap、刷新、取消与 close

`FoundationSdk.bootstrap`、`Runtime.bootstrap` 与 `Runtime.refresh_now` 都是 async。bootstrap 对瞬时 Core 不可用、超时或新鲜 attestation 失败做有限次数重试，每次重试生成新 request ID/nonce；安全绑定、root pin、trust domain/revision/epoch、Manifest digest、签名结构、水位或持久状态错误立即 BLOCKED。在线刷新使用 singleflight；只有可证明较旧的 `revision_conflict` 候选且当前材料仍新鲜有效时，才可在不覆盖旧材料的前提下 DEGRADED。相同八项水位计数但 digest 改变属于当前完整性冲突，并在 freshness 之前判定，不进入可隔离候选路径；即使候选已过期也保持 `integrity_error`、进入 BLOCKED、清空 capabilities 且不替换旧持久材料。其他安全失败同样进入 BLOCKED。`DEGRADED -> DEGRADED` 的再次失败原位更新 generation 与原因，保留当次错误码。发布 READY 前在 Runtime 锁内对同一 ReceivedAnchor 再做一次最终 freshness 检查；候选在 `compare_and_save` 前已过期时不得进入保存，保存后才失效时则丢弃旧内存材料并进入 `STALE`，不允许旧材料与更高的持久水位并存。进入 `STALE` 后只能通过完整在线 bootstrap 从已提交水位取得更新的新鲜材料；bootstrap 的重试同样以已提交水位为下一次 CAS 基线。

`await runtime.close(grace, cancellation=...)` 幂等。它先标记关闭并禁止新工作，再传播取消到 bootstrap、refresh、timer、等待者和传输/KMS；grace 到期后进行第二次强制取消，并以固定上界等待任务收敛。仍不收敛时返回稳定 `close_timeout`，保留未收敛任务 owner 供再次 `close` 回收；不会无超时 gather。全部收敛后的 Runtime 为 EMPTY、capabilities 为空，不能再次 bootstrap 或执行授权，必须创建新 Runtime。取消 bootstrap 不会发布 READY。

### 离线示例与 UNCOVERED

```bash
uv run --project sdks/python --frozen python sdks/python/examples/runtime-bootstrap.py
```

示例不注入假 Core 成功、不携带私钥或 Secret；它演示六字段 pin 的本地拒绝、wall 回拨不续命、monotonic 回拨 fail-closed 与等号边界。真实 IdP/Keycloak、Core、完整正向生产 bootstrap/readiness、FS-02/FS-03 材料与策略验证、真实 KMS/HSM、持久跨实例 ReplayStore、HTTP 重试/幂等集成、本地 PEP、L2/L3、生产部署和 SDK GA 均为 **UNCOVERED**，不得用 tests/conformance 替身声称为生产覆盖。

## FS-02 Identity、Context 与 ReplayGuard（T13）

`foundation_sdk.runtime` 提供进程内 FS-02 公共 API；除 D1 的异步持久 `ReplayGuard` 仅在 `foundation_sdk.runtime` 导出外，其余符号也按名从 `foundation_sdk` 包根导出：

```text
IdentityVerifier / VerifiedIdentity / IdentityVerificationError
OidcCredential / OidcTrustConfig / OidcIdentityExpectation / ActorAssertionCredential / ActorAssertionExpectation
IdentityMappingSource / VerifiedExternalIdentity / VerifiedIdentityMapping
JwksFetcher / JwksFetchLimits / JwksHttpResponse / TrustBundleMaterial
ContextFactory / ContextVerifyExpectation / ContextReduction / SigningKeyBinding
VerifiedContextMaterial / VerifiedMaterialSource / ReplayReceipt
context_envelope_signing_input / ContextEnvelopeSigningInput
foundation_sdk.runtime.ReplayGuard（异步持久 guard）
```

- **D1 命名边界**：包根 `foundation_sdk.ReplayGuard` 仍是 S04 同步 L0 test adapter（`consume(verified, *, effective_now) -> ReplayRecord` 签名与行为不变，`conformance/isolation.py` 与 S04 测试继续使用）；FS-02 异步持久 `ReplayGuard` 仅位于 `foundation_sdk.runtime`，两者不是同一对象，不提供别名或兼容层。
- `IdentityVerifier(clock=..., jwks_fetcher=..., oidc_configs=(...))` 通过 `verify(credential, expectation, *, deadline, cancellation)` 返回 provenance 密封的 `VerifiedIdentity`。OIDC 路径：`OidcCredential` 包装 compact JWT（`repr`/`str` 脱敏，原文不进入结果或异常）；`OidcTrustConfig` 在构造时 fail-closed 校验 issuer/固定同源 `jwks_url`/audiences/可选 client ids/`("RS256",)`/限额（默认与上下界对齐 T07 `OidcConfig`），非 loopback 必须 HTTPS，loopback HTTP 仅 `allow_loopback_http_for_tests=True`。缓存按 issuer 隔离且只缓存公钥；未知 `kid` 只在 `IdentityVerifier.verify` 内触发一次有界 singleflight 刷新，冷却或窗口预算耗尽返回 `rate_limited`；`ContextFactory.verify` 永不联网或刷新。
- OIDC 校验复用 T07 语义：严格 base64url 与严格 JSON（重复键、BOM、不安全整数拒绝）、header 只允许 `alg/kid/typ`、`alg=RS256`、`typ` 若存在必须 `JWT`、Bearer `typ`、`iss`/`azp`/`client_id`/`clientId`/唯一 `aud`/`iat`/`nbf`/`exp` 校验；`groups`/`roles`/`realm_access`/`resource_access` 永不读取、不进入 principal/证据；ActorAssertion 不被当作 bearer。`IdentityMappingSource` 是窄注入 port（同步或异步均可），只接收已验证外部事实 `VerifiedExternalIdentity`；SDK 重算 `principal_digest` 并要求 `principal.actor_kind == expected_actor_kind` 与 tenant 一致。mapping 缺失/禁用由 source 抛 `forbidden`，digest 不符/actor_kind 不符/tenant 不符/revision 非 canonical 为 `integrity_error`，source 不可用/超时为 `unavailable`/`timeout`。外部 OIDC 路径的 `method` 由受信 `expected_actor_kind` 派生：`END_USER → OIDC_USER`、`CALLER_ONLY → OAUTH_CLIENT`。
- `ActorAssertionCredential` 路径复用 `verify_actor_assertion`：`ActorAssertionExpectation` 携带 `TrustBundleMaterial`（构造与每次视图使用都重跑 `validate_trust_bundle`）；校验 `IssuerTrust`（`ACTOR_ASSERTION` 用途、ACTIVE、窗口、expected audiences 子集、`allowed_actor_kinds`），并按 `(kid, issuer, effective_now)` 只从已验证 TrustBundle 选择 ACTOR key（issuer 匹配、含 `ACTOR` 用途、`ACTIVE`/`RETIRING`、key 与 root 窗口有效、root ACTIVE）；`RETIRING` 仅在 key 窗口内的旧材料有效。`VerifiedIdentity` 暴露 `principal`/`principal_digest`、`identity_revision`/`identity_epoch`、`actor_kind`、`method`、`issuer`、`external_subject_digest`、`verified_kid`、`key_thumbprint`、`expires_at`、`execution`/`actor_context`/`assertion_reference`/`assertion_digest`/`execution_context_digest`/`actor_context_digest`（ActorAssertion 路径逐一自洽；OIDC 路径为 `null`）与 `verification_evidence` 安全字段投影；不含原始 token/assertion/私钥，属性返回副本。
- `TrustBundleMaterial` 的只读 trust view 额外提供 `require_issuer_trust`、`actor_assertion_trust_view`、`context_envelope_trust_view` 与 `check_assertion_reference`（复核 issuer trust、`allowed_actor_kinds`、ACTOR key 的 issuer/thumbprint/state/窗口与 root）；未知/禁用/错用途/错 issuer/越窗/REVOKED 一律 `unauthenticated`，TrustBundle 自身窗口或 `max_stale_ms` 失败保留 `validate_trust_bundle` 的 `snapshot_stale` 等原值。
- `ContextFactory(config=..., signing_key=..., material_source=...)` 要求 `SdkConfig.required_key_purposes` 与 `key_provider.purposes` 都包含 `CONTEXT_ENVELOPE`。`create(identity, execution, scope, binding, *, audience, ttl, traceparent, not_after=None, extensions=None, deadline, cancellation)` 只接受 provenance 密封的 `VerifiedIdentity` 与当前 `VerifiedContextMaterial`；通过 `context_envelope_signing_input(...).finalize(...)` 与 `sign_with_key_provider` 完成真实 KeyProvider 签名（`context_envelope_signing_input` 是 S04 加性纯函数，复用闭合 schema/header/domain 校验，不改变 `sign_context_envelope`/verify/replay 行为）。D2：`CALLER_ONLY` 必须 session/delegation/assertion reference 与 `assertion_digest` 全为 null；`END_USER` 必须 `session.state=ACTIVE` 且 `assertion_reference` 非 null（尚无 ActorAssertion 的 OIDC END_USER 需先由 T10 建立 session/ActorAssertion 再签发 Envelope）。`iat/nbf/exp` 取自注入 `Clock.wall_time()`，`exp-iat = ttl ≤ 120s`、`exp ≤ identity.expires_at`、`scope.not_after ≤ not_after ≤ exp`，`jti` 每次物理调用由 CSPRNG 生成。
- `ContextFactory.verify(envelope, expectation)` 是 `[no-io]` 同步纯本地验签：只读 `expectation.material`，不读取 Clock/KeyProvider/MaterialSource，不访问网络或存储；复用 `verify_context_envelope` 并追加 D2 不变量与 assertion reference 的 TrustBundle 复核，返回既有 `VerifiedContext`（保留 `VerifiedAuthorizationScope` provenance seal）。`attenuate(context, reduction, binding, ...)` 只接受 `VerifiedContext` 与 `ContextReduction{scope, execution?}`（或同形 mapping），复用 `attenuate_authorization_scope` 机械缩小 action/resource selector/operation/payload/ResourceFacts/字段投影/freshness/approval/deadline；`parent_scope_digest` 必须等于父 scope 摘要，extensions 只能原样保留或删除父级键，`hop+1 ≤ 32`，`parent_envelope_digest = raw_envelope_digest(parent.raw_jws)`，新 `jti` 不复用父值；子 principal/session/delegation/assertion reference/identity_epoch 不变，`identity_revision` 不回退，delegation `remaining_depth` 只减不增；签名后以 `verify_context_envelope(..., parent_context=context)` 自校验。
- **DataScope 机械衰减**：`attenuate_authorization_scope`（以及 `ContextFactory.attenuate`）按冻结 wire-contract §5.1.2 校验 `data_scope`：父为 null 时子可为任意合法 DataScope；父非 null 时子必须与父规范相等，或根为 `AND`、参数恰含一个与父表达式规范相等的成员、其余为合法 DataScope 谓词（复用 `policy._data_scope_attenuates`；禁止 OR 包裹/否定父级/改写父/扩大/未规范排序/重复，违反为 `invalid_request`），且 `resource_type`/`required_features`/`attribute_schema_digest`/`policy_revision` 必须相等。action/resource/operation/payload/ResourceFacts 仍精确相等，field_projection/freshness/approval/deadline/audience 规则不变。
- `ReplayGuard(store, *, binding, clock)` 是异步持久 guard：`consume(context, binding, *, effective_now, deadline, cancellation)` 经 FS-01 `ReplayStore` port 与 `consume_replay_once` 原子消费 `(iss, aud, jti)`；namespace 固定为 `context_envelope_jti`，owner key 为跨语言一致的内部编码 `omni.foundation.replay-owner.v1:` + base64url(SHA-256(`omni.foundation.replay-owner.v1` || 0x00 || JCS([iss,aud,jti])))（不是 Wire 摘要域），`binding_digest = context.request_binding_digest`，TTL = `(expires_at - effective_now) + 120s`。仅当已验证事实共同证明 `scope.effective_freshness_class == PUBLIC_NONSECURITY`、`effective_action.effective_category == PUBLIC_NONSECURITY`、action/resource type 相等、`CALLER_ONLY` 且无 session/delegation/assertion reference 时才返回 `None` 且不写 store；`LOCAL_READ` 及其余类别一律消费；没有调用方豁免参数，也没有内存默认实现。`NEW` 返回 `ReplayReceipt{iss,aud,jti,request_binding_digest,first_consumed_at,expires_at,retain_until}`（`retain_until = expires_at + 120s`）；`REPLAY → replay_detected`、`CONFLICT → replay_conflict`、binding 不符 `context_mismatch`、store 不可用/超时/取消/时钟回退按稳定错误码 fail-closed。
- 错误分类（`ContractError.error_code`）：配置构造错误 `invalid_configuration`；凭证/Envelope/参数形状、非 canonical base64url、严格 JSON 失败、重复键、非法时间格式或数值溢出为 `invalid_request`（token 超过 `max_token_bytes` 为 `limit_exceeded`）；expectation 的 issuer 未在 `IdentityVerifier` 配置白名单为 `invalid_request`；token 签名/`iss`/`aud`/`typ`/`azp`/时间窗/未知 kid、issuer trust/key 用途/state/窗口/actor kind/audience 不允许、assertion reference 不匹配为 `unauthenticated`（ActorAssertion/Envelope 原语既有的签名/issuer/audience/payload `integrity_error` 保持原值）；JWKS 响应超字节或 `max_keys` 为 `limit_exceeded`，HTTP 非 200 为 `unavailable`，重定向/畸形 JSON/私有字段/弱 RSA/重复 kid 为 `integrity_error`，未知 kid 刷新冷却或窗口预算耗尽为 `rate_limited`；mapping 禁用为 `forbidden`、principal/digest/actor_kind/tenant/revision 不一致为 `integrity_error`、不可用/超时为 `unavailable`/`timeout`；`CALLER_ONLY` 携带非空 reference/digest 或 `END_USER` 缺 reference 为 `integrity_error`；KeyProvider 未授权 purpose 为 `forbidden`、port 失败为 `unavailable`/`timeout`/`cancelled`、返回不匹配为 `integrity_error`。
- 测试与示例：`sdks/python/tests/fixtures/fs02/{oidc-rs256-fixture.json,core-fixtures.json}` 是 `test_only` 公共材料（真实 RSA-2048/Ed25519 公钥与签名，不含私钥或原始凭证）；`tests/runtime/fs02_support.py` 在运行期生成真实密钥、loopback HTTP JWKS 服务与 SQLite 持久 test ReplayStore（显式标记 `test_only`，不是生产 ReplayStore）。真实 IdP/Keycloak、Core/PostgreSQL 联合运行、生产 HTTP/TLS JWKS 适配器、生产 `IdentityMappingSource`、生产持久 ReplayStore、KMS/HSM、HA/PITR、PEP/Decision、HTTP/MCP/WS、L2/L3 与 GA 均为 **UNCOVERED**。

```bash
uv sync --project sdks/python --frozen
uv run --project sdks/python --frozen pytest sdks/python/tests
uv run --project sdks/python --frozen python sdks/python/examples/fs02-identity-context.py
```

## Fence / Approval / Permit（S07）

`foundation_sdk.execute_fence_approval_operation` 与 Contract 共用 14 个参考 operation：Application scope 派生、ApprovalOperation/Case/Grant/decision/callback、Permit 逻辑摘要与签发恢复、只读 discover、消费登记、发送 owner CAS、outcome 与 fence state digest。发出 Case/Grant/Permit 或回调 mutation 时必须注入 signer；SDK 不含生产私钥，也不以布尔值声称真实服务已通过。S07 的 46 条语言中立向量由 Python/TypeScript 对同一输入输出 digest 与稳定错误码比对。每次 `record_permit_outcome(..., attempt=True)` 都按 `effective_now` 重验 Permit、Grant、fence 与撤销状态；恢复及发送在同 epoch 必须保持原 `fence_state_digest`。`record_permit_outcome` 的输入必须显式提供稳定 `owner_id`；同一 owner 仅可在幂等 provider 上最多三次发送尝试，非幂等重试、第二 owner、过期或撤销 Permit 以及终态后调用均零副作用拒绝。

可执行示例：`uv run --project sdks/python --frozen python sdks/python/examples/fence-approval.py --catalog contract/generated/catalog.json --vector contract/generated/vectors/fence-approval.json`。真实 Flowable、Fence primary、持久事务、KMS、provider 幂等和业务执行仍为 UNCOVERED。

## 验证与未覆盖边界

```bash
uv run --project sdks/python --frozen pytest sdks/python/tests
```

真实 IdP/Keycloak、Manifest 接受/激活服务、RegistrationFacts 服务、Fence/Core、生产信任材料、注册 revision 分配、PEP、真实 Policy service/store、业务 SQL/query executor、Trust、Fence、Approval/Permit、HTTP/MCP/WebSocket 生产服务与真实传输、持久 Replay/Nonce、Async worker 调度、真实 Event/Audit/Usage、L2/L3 互操作和生产准入仍为 UNCOVERED。S05-05 只证明累计十八项 public operation（六项有界 AST/DataScope、四项 RBAC source/provenance 摘要、四项 fragment/bundle/typed validation proof 与四项 authorization/delegation/decision/head）在三端契约与 runnable case 上一致；`policy_bundle_compile` 输出的 bundle 未签名验证，self/provenance proof 不是 ALLOW、Grant、Permit 或执行证明，也不执行 PEP 决策。

## S08 HTTP/event helpers

foundation_sdk.http_events consumes the generated S08 schemas and vectors. It exposes HTTP_EVENT_OPERATIONS and execute_http_event_operation for language-neutral conformance, plus idempotency, cursor, CloudEvent, audit and Usage helpers. Run python sdks/python/examples/http-events.py to verify all accepted and rejected vectors with no transport or side effects.

## 事务性 Audit/Usage Outbox（FS-05 / OP635）

安装后的 `foundation_sdk` 包根导出 `TransactionContext`、`OutboxLease`、`AuditOutboxBatch`、`UsageOutboxBatch`、`OutboxLeaseResult`、`DeliveryResult`、`AuditOutboxPort`、`UsageOutboxPort`、`OutboxSender`、`DispatchRequest`、`DispatchReport`、`AuditDispatcher`、`UsageDispatcher`、`sign_audit_record`、`sign_usage_record` 与 `sign_cloud_event`；wheel 与从 sdist 构建的安装包必须提供同一入口。`KeyPurpose` 只增加 `audit_record`、`usage_record` 与 `cloud_event`，请求签名时分别精确传入对应用途，不放宽既有 context/async/delegation 用途。

`AuditOutboxPort` 与 `UsageOutboxPort` 是业务适配器边界，`kind` 分别为 `audit` 和 `usage`。业务在自身 Unit of Work 中创建不透明的 `TransactionContext`，并把原对象传给同库的 `append(tx, event, ...)`；SDK 不构造业务事务、不保存连接，也不调用 begin/commit/rollback。批次中的 CloudEvent 和嵌套 AuditRecord/UsageRecord 都处于未签名状态：记录用空 `signatures` 数组，CloudEvent 省略 `omnisignature`。SDK 返回不可变深拷贝，adapter 后续修改原字典不会改写批次。

派发器只接收调用方注入的业务 sender，不提供默认网络实现：

```python
from datetime import timedelta
from foundation_sdk import (
    AuditDispatcher,
    Cancellation,
    Deadline,
    DispatchRequest,
)

dispatcher = AuditDispatcher(
    outbox=business_audit_outbox,  # 业务拥有事务与持久存储
    sender=business_sender,
    key_provider=injected_key_provider,
    key_ref="prod_audit_2026_01",
    clock=injected_clock,
)
report = await dispatcher.dispatch_batch(
    DispatchRequest(owner_id="outbox_worker_1", limit=100, lease_ttl=timedelta(seconds=30)),
    deadline=deadline,
    cancellation=cancellation,
)
assert report.acked + report.nacked_retryable + report.nacked_terminal + report.lease_lost + report.deferred == report.leased
```

`limit` 为 `1..1000`，`lease_ttl` 为正且不超过一天；owner、lease 与事件 ID 使用 Wire 的规范 ID。端口返回的租约必须属于请求 owner、fence 不得回退、TTL 不得长于请求值、批次不得为空或超过 limit。存储层必须用单调递增 fence 与条件写实现接管；旧 owner 的 ack/nack 返回 `LEASE_LOST` 且不得推进持久状态。派发器发现租约到期或收到 `LEASE_LOST` 后立即停止，未处理条目记入 `deferred`；取消后无法确认的当前条目和余下条目也记入 `deferred`。`sent` 只统计 sender 返回 `ACCEPTED` 的次数，可在随后 ack 丢失时与 `lease_lost` 或 `deferred` 重叠。

每条事件在调用 sender 前重新校验闭合 schema、digest、CloudEvent 与记录的身份/序列/scope 绑定以及 Usage 符号、更正引用、范围和单调位置。校验失败不发网络请求，并以 `retryable=false` nack 隔离。`ACCEPTED` 才 ack；`REJECTED` 以 terminal nack；`RETRYABLE`、`UNKNOWN` 或 sender 普通异常以 retryable nack。ack/nack 结果不确定、存储不可用、未知枚举或时钟损坏使用稳定的 `ContractError` 向上抛出，不伪造成功报告。ack/nack 每次只提交当前事件 ID 的单元素子集，由业务存储原子应用；重复投递仍可能发生，接收方必须按 Wire 契约的 `(source,id)` 与 aggregate sequence 去重。

三个签名函数生成单签名 Compact JWS。AuditRecord 和 UsageRecord 的签名为 `omni-audit-record+jws` 或 `omni-usage-record+jws`，覆盖去 `record_digest`、`signatures` 后的 canonical body；CloudEvent 的 `omni-cloud-event+jws` 覆盖去 `omnisignature` 后的完整事件，其中嵌套记录已有签名。protected header 闭合为 `alg=EdDSA`、`kid`、对应 `typ`、`contract_version=1.0` 与精确 `digest_domain`，调用方不能传入任意 purpose、domain 或 header。`sign_cloud_event` 不修改输入并拒绝重复或结构不符的嵌套 JWS；密钥端点仍必须由业务装配提供生产 KMS/HSM 实现。

Audit 与 Usage 使用不同的 batch 名义类型、端口 kind、dispatcher、sender 调用和 key purpose；把 Usage batch 交给 Audit dispatcher 会在签名或发送前失败。`sign_usage_record` 复用既有 `validate_usage_record`，因此负 `CHARGE`、非正 `REVERSAL`、零 `ADJUSTMENT` 仍拒绝。更正必须对照可信的追加式来源账本；该独立签名入口没有可信 ledger 参数，所以会对缺少原记录上下文的 `REVERSAL`/`ADJUSTMENT` fail-closed，不得用空映射或假历史放行。业务仍用 `UsageLedger`/`validate_usage_record(records=...)` 维护原 CHARGE、更正方向、ring、scope 和严格递增位置语义；本切片不新增生产数据库或中央 Usage 账本。

真实业务 SQL/PostgreSQL outbox、跨实例原子 ack/nack、KMS/HSM key provider、Collector、OTel 到 Usage 的边界、后台调度器、生产网络 sender 与长期清理策略均为 **UNCOVERED**。测试 fake 只证明端口与故障路径，不是生产默认实现。

## FS-03 Policy 材料接受与 LocalPep

包根 `__all__` 新增（`foundation_sdk.runtime` 同样可导入，`runtime.__all__` 保持既有 FS-01/FS-02 精确集合不变以不破坏 `test_fs02_public_api` 回归）：
`PolicySnapshotSource`、`PolicyMaterialConfig`、`PolicyMaterialLimits`、`PolicyRecoveryCheckpoint`、`VerifiedPolicySnapshot`、`PolicySnapshotAuthority`、`PolicyRefresher`、`RefreshReport`、`RuntimePolicyMaterialSource`、`PolicyMaterialSource`、`LocalPep`、`Decision`。

- **材料接受**：`PolicySnapshotAuthority` 实现 FS-01 `BootstrapAuthority`，经注入的 Wire 类型 `PolicySnapshotSource`（`bootstrap/head/snapshot/attest/revocations`）验证 `BootstrapResponse`（请求回显、`response_digest`/签名、六字段 `BootstrapTrustPin` 与 root 轮换链、`sdk_min_version`、时间窗）、完整 `SnapshotContent`（`TrustBundle`、`PolicyBundle` 自校验与 `EffectiveActionDescriptor`/已签名 Manifest/Hook/DataScope/RESOURCE_INSTANCE 交叉校验、`IdentitySnapshot`、`RegistrationSnapshot`、`RevocationPage`）、`PolicyAttestation` 与 `SnapshotHead`、SDK-local `PolicyRecoveryCheckpoint` 与防回滚水位。`VerifiedPolicySnapshot.resource_attribute_type_map()` 从 bundle 引用的已签名 `ResourceDescriptor` 派生 bundle 级 `resource_attribute_type_map`（同名属性类型冲突以 `integrity_error` fail-closed），接受期的类型绑定表达式校验与 `LocalPep` 求值都使用该 bundle 级映射（T17 / 计划 §5.2 步骤 6；按 (rule, action) 的已声明属性校验保留）。空创世 `RevocationPage`（`entries=[]`，wire §6.5 合法）的检查点保留位置 cursor，但映射到冻结 `snapshot_load` 八字段水位时 `highest_revocation_cursor`/`highest_revocation_digest` 成对为 null（未应用任何撤销条目），刷新与重启保持一致。
- **D-FS03-05**：bootstrap 响应中的 `policy_attestation` 只做结构/签名/头/content 绑定验证，不作为 READY 依据；READY 依赖 SDK 构造的闭合 `AttestationRequest`（新 `request_id`/随机 nonce/`known_content_digest`）往返与冻结 `validate_policy_attestation`。真实 Foundation 在线 bootstrap/attestation 为 UNCOVERED。
- **持久化**：`PolicyMaterialEnvelope`（`schema`/`sdk_version`/`snapshot_head`/`snapshot_content`/`policy_recovery_checkpoint`）作为 `snapshot_bytes` 写入既有 `SnapshotStore`，`snapshot_digest`/`watermark.digest` 为该 envelope 的 sha256；同 revision 刷新不改变 envelope（每次新签的 `attestation_id`/`issued_at`/`valid_until`/`max_stale_ms` 随 `VerifiedBootstrap`/`VerifiedMaterialBundle` 传播）。`Runtime` 仅加性新增 `material`、`effective_now()` 与 `refresh_now(reason=None)`。
- **LocalPep/Decision**（同步、无 I/O）：`LocalPep(material_source).authorize(context, invocation, fresh_facts=None)` 与 `authorize_approval_request(context, approval_operation, invocation, fresh_facts=None)`。顺序：材料可用性与锚定 `effective_now` → 第一步 `validate_action_invocation` 对 sealed `VerifiedAuthorizationScope` 与当前签名 `EffectiveActionDescriptor`/`ResourceDescriptor` 比较（action/resource_type 相等、sealed scope `action`/`resource.resource_type` 与当前 descriptor 一致、类别不降级、`CRITICAL_APPROVAL` 需 `approval_required`、action/resource/operation/payload/ResourceFacts 摘要/field projection）→ context 身份 revision/epoch、当前身份记录/session/delegation 当前性与 `effective_now` 时间窗（context 过期与 scope `not_after`）→ selector（`PRINCIPAL_DIGEST`/`USER_ID`/`MEMBERSHIP_ID`/`ORG_UNIT_ID` + `module_ids`，`OrgUnitRecord` 必须 ACTIVE 且在时间窗内）→ 签名 `EffectiveActionDescriptor.effective_category`（`FRESH_SENSITIVE`→`DENY fresh_facts_required`，`CRITICAL_APPROVAL`→`DENY approval_facts_required`，不得按条件命中降级）→ freshness（`min(attestation,bundle,descriptor,类别 300000/60000)`，`age >= bound`、`effective_now >= valid_until`、scope `not_after`、future `issued_at`>5000ms 等号边界）→ 冻结表达式求值（DENY 优先、baseline DataScope AND-root 缩窄与 field projection 子集、指令预算超限 `runtime_evaluation_error`，使用 bundle 级 `resource_attribute_type_map`）→ `RegistrationSnapshot` 当前 MANIFEST/WORKLOAD ACTIVE（`DENY registration_not_active`；MICROFRONTEND 状态仅影响 Portal）→ 不可变 `Decision`（`materials`/`constraints`/`effective_deadline`；`grant_binding`/`permit_binding` 恒为 null）。`fresh_facts` 非 None 一律 fail-closed（FS-04 `VerifiedFreshFacts` 未实现，UNCOVERED）。
- **错误分类（D-FS03-06）**：结构合法但策略/能力/事实拒绝返回 `Decision(DENY, reason_code=...)`；篡改/完整性/过期/scope 不符/扩权/未知 feature/坏 bundle 抛 `ContractError`（稳定 `error_code`）。
- **示例与验证**：`uv run --project sdks/python --frozen python sdks/python/examples/fs03-policy-pep.py`（离线、临时测试密钥、显式 UNCOVERED 标记）；跨语言向量见 `conformance/local_pep/`（`bash conformance/run-local-pep.sh`）。
- **UNCOVERED**：真实 Foundation 在线 bootstrap/attestation/平台互操作、`PolicySnapshotSource` HTTP 适配、生产 `PolicyRecoveryCheckpoint` 服务端分配、完整 `PolicyBundleValidationContext` provenance proof（D-FS03-04，仅验证 self-consistent compiler provenance）、`FreshFactsBundle`/`FenceAttestation`/`RegistrationFacts`（FS-04）、Grant/ExecutionPermit 审批闭环（FS-04B）、生产 KMS/HSM/TLS/HA/PITR 与性能 SLO。
