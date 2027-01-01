# Foundation Policy 内部 Python API 与 CLI

`foundation_core.policy` 与 `foundation-policy` 是 Foundation Core 的内部实现契约，服务于 FP-02 S1 的 Policy RBAC 编译、完整合成、`EffectiveActionDescriptor`、`PolicyHead`/`PolicyBundle` 签名、compiler provenance 与恢复检查点。它们不是公开 HTTP 管理 API：本切片不新增网络路由、OpenAPI、Wire schema、公开错误码或 readiness；内部 `PolicyError` 若未来映射到 HTTP，必须由独立公共适配层按冻结契约和 RFC 9457 设计。

## 冻结语义复用

`foundation_core.policy.compiler` 不复制 canonical JSON、domain-separated digest、RBAC 规则生成、bundle 合成或 head 校验算法。它通过 `foundation_contract.execute_policy_operation` 调用冻结的 18-operation 允许列表中的 `policy_scope_validate`、`policy_rbac_inputs_digest`、`policy_rbac_compile`、`policy_source_digest`、`policy_fragment_digest`、`policy_bundle_compile`、`policy_bundle_self_validate`、`policy_bundle_provenance_validate`、`policy_composition_digest` 与 `policy_head_validate`，并保留 `policy_decision` 作为 DENY 优先语义的离线对拍入口。平台只负责输入编排、持久化、受控签名、CAS 发布与恢复重建；任何输入不匹配、缺依赖、额外依赖或缺 scope 层都交由冻结操作以 `integrity_error`/`invalid_request` 拒绝，平台不得静默修复或重写 effect、condition、DataScope、字段投影、selector 或权限。

RBAC 输入摘要分为两层，均来自冻结操作输出：

- 每个源 scope 的 `rbac_input_digest` 以 `omni.foundation.rbac-input.v1` 覆盖完整 `{role_definitions,role_bindings}`（含未生效/非 ACTIVE 项）；平台从冻结 `policy_rbac_inputs_digest` 的规范化输出上使用 `foundation_contract.semantics.domain_separated_digest` 计算，不自行实现规范化。
- 目标 bundle 的 `rbac_input_digest` 直接等于冻结 `policy_rbac_inputs_digest` 对实际参与合成的 `[{scope,role_definitions,role_bindings}]` 的结果；`composition_digest`、`manifest_set_digest`、`content_digest` 分别由冻结操作按 `omni.foundation.policy-composition.v1`、`omni.foundation.manifest-set.v1`、`omni.foundation.policy-bundle.v1` 计算。

`compiler._execute` 对冻结操作返回的 `invalid_request` 只在外部观测耗时达到 45ms（接近冻结 50ms 本地 deadline，该预算包含每次调用的 JSON Schema 校验开销）时最多额外重试 2 次，用于吸收解释器/校验抖动；确定性非法输入、结构/预算/语义拒绝不重试并原样映射冻结错误码，最终仍以冻结 `invalid_request` 拒绝。

`compile_bundle` 先用占位 compact JWS 调用一次 `policy_bundle_compile` 得到冻结合成的完整 body（不含 `content_digest`/`content_signatures`），用 CONTENT key 对 canonical body 真实签名后再调用 `policy_bundle_compile`，随后执行 `policy_bundle_self_validate` 与带完整上下文的 `policy_bundle_provenance_validate`。占位签名仅存在于内存中、绝不持久化或暴露；最终 bundle 只保留真实签名。

## 范围与依赖层

- 目标 scope 只允许 `GLOBAL`（仅 GLOBAL 输入）→ `TENANT`（GLOBAL + 目标 tenant）→ `CALLER`（GLOBAL + 目标 tenant + 目标 caller），按该顺序一一对应；缺层、重复层、乱序、额外层或跨 tenant/caller scope 输入均为 `integrity_error`。
- 目标 scope 的输入 `policy_revision` 必须等于 bundle `policy_revision`；`policy_dependencies` 由编译结果原样生成，每项包含 `scope/revision/digest/rbac_input_digest`。
- `policy_dependencies` 之外的 tenant/caller role、binding、permission、action、template 或 source digest 不会进入目标 bundle；平台以冻结 provenance 校验拒绝注入。
- 编译输入 `resource_attribute_types` 与 `resource_attribute_type_map` 必须与冻结 `policy_bundle_compile`/`policy_bundle_provenance_validate` 的实际使用集合精确一致；空规则+空 effective actions 的「空组合」被冻结 `policy_bundle_compile` 拒绝（`manifest_actions` schema 要求至少一项，且与规则/descriptor 集合必须精确相等）。S1 不提供撤销/空 tombstone 路径；若后续撤销切片需要空组合，必须升级并按契约修订处理，不得私改冻结语义。

## 编译请求（compile/publish 输入）

`compile` 与 `publish` 接受同一份闭合 JSON 对象（内部输入，不是 Wire 对象）：

| 字段 | 约束 |
| --- | --- |
| `target_scope` | 冻结 `PolicyScope`，经 `policy_scope_validate` 校验 |
| `bundle` | 闭合 `{bundle_id, policy_revision, created_at, max_stale_ms?}`；`max_stale_ms` 不得超过配置上限与输入窗口交集 |
| `inputs` | 与适用依赖层一一对应的数组；每项闭合 `{scope, policy_revision, input_window, rbac_input 或 rbac_input_revision, effective_actions?, direct_rules?}` |
| `manifests` | 已接受 Manifest 文档数组，经冻结 `validate_manifest` 校验；用于 `EffectiveActionDescriptor` 绑定、窗口与 Hook 审批检查 |
| `resource_attribute_types` / `resource_attribute_type_map` | 冻结 schema 的资源类型数组与属性类型映射 |
| `effective_now` | 严格 `YYYY-MM-DDTHH:mm:ss.sssZ`；决定 RBAC 生效过滤、签名 key 窗口与 provenance 时间窗 |
| `compiler?` | 可选 `{owner,version,revision}`；出现时必须与配置的 compiler 身份精确一致 |
| `not_before`/`valid_until` | 可选；出现时必须等于全部输入窗口交集（最大 `not_before`、最小 `valid_until`），否则冻结操作拒绝 |

`inputs[].effective_actions` 为 `EffectiveActionDescriptor`。平台在冻结 `policy_rbac_compile` 与 bundle 编译前逐个校验：

- `manifest_digest` 必须指向 `manifests` 中的已校验 Manifest；`action/resource_type/declared_category` 必须等于 Manifest 的 `ActionDescriptor`。
- `effective_revision` 必须等于来源 Manifest 的 `manifest_revision`；`effective_category` 只能等于 `declared_category`（Core 1.0 无 OA 运行时，审批提升一律拒绝）；`effective_max_stale_ms` 不得超过冻结类别上限或声明值（`LOCAL_READ` ≤ 300000、`LOCAL_WRITE` ≤ 60000、`FRESH_SENSITIVE`/`CRITICAL_APPROVAL` = 0）。
- 任一 Manifest Hook 为 `REQUIRE_APPROVAL` 且引用本次发布的 action，或 action 的 `declared_category`/`effective_category` 为 `CRITICAL_APPROVAL`，或任何规则 `effect` 为 `APPROVAL_REQUIRED`，整次编译/publish 以 `forbidden` 原子拒绝。`build_effective_action` 对审批提升同样直接返回 `forbidden`。
- 校验失败或审批拒绝时，publish 事务整体回滚：不创建 compiler revision、RBAC input、fragment、revision、head 或 checkpoint。

`inputs[].direct_rules` 是可选 DIRECT 规则数组（`rule_id/rule_revision/effect/actions/resource_types/required_features` 必填，其余为 PolicyRule 字段），供 DENY 优先组合与审批规则拒绝验证；平台调用冻结 `policy_source_digest`（`source_kind=DIRECT`）规范化并生成 `source_digest`，随后用冻结 `policy_fragment_digest` 重算 fragment digest。ROLE_BINDING 规则同样在编译期通过独立 `policy_source_digest` 调用复算每个规则的 `source_digest`。

## EffectiveActionDescriptor 构造

`build_effective_action(manifest, action_urn, *, effective_now, effective_max_stale_ms=None, effective_revision=None, policy_approval_required=False)` 从校验后的 Manifest 派生规范 descriptor：`effective_category = declared_category`、`effective_revision = manifest_revision`、`effective_max_stale_ms` 默认等于声明值（可收紧）、所有审批字段为 null；以冻结 `effective_action_digest` 计算 `action_descriptor_digest`，再经冻结 `validate_effective_action` 复核。Manifest 若声明 `CRITICAL_APPROVAL` action、存在 `REQUIRE_APPROVAL` Hook 或调用方声明 `policy_approval_required=True`，直接抛出 `forbidden`。

## 签名与用途隔离

`foundation_core.policy.signing` 定义运行时检查的 `ContentSigner` 与 `AttestationSigner` Protocol，并只随包提供 isolated-local 文件 signer：

- `FilePolicyContentSigner`（用途 CONTENT）：只允许签 `PolicyBundle.content_signatures`（`typ=omni-policy-bundle+jws`、`digest_domain=omni.foundation.policy-bundle.v1`）与内部恢复检查点（`typ=omni-policy-recovery-checkpoint+jws`、`digest_domain=omni.foundation.policy-recovery-checkpoint.v1`）。
- `FilePolicyAttestationSigner`（用途 ATTESTATION）：只允许签 `PolicyHead.head_signatures`（`typ=omni-policy-head+jws`、`digest_domain=omni.foundation.policy-head.v1`）。
- 两者只接受普通、非 symlink、权限严格 `0600`、大小不超过 16 KiB 的无口令 PKCS#8 PEM Ed25519 私钥（`O_NOFOLLOW` 与可用的 `O_NONBLOCK`，同一 FD 上 `fstat`）；`production` profile 直接 `configuration_error` fail-closed。protected header 只允许 `{alg=EdDSA, kid, typ, contract_version=1.0, digest_domain}` 的闭合集合，拒绝 `jku/x5u/jwk/crit/b64`；私钥不进入环境变量、命令行、数据库、stdout/stderr 或 `repr`。
- 签名与验签 key 必须来自当前 TrustBundle（按 policy scope 解析：TENANT/CALLER 优先该 tenant 的 TENANT TrustBundle，否则回退 GLOBAL；GLOBAL 使用 GLOBAL TrustBundle），并由冻结 `validate_trust_bundle` 在 `effective_now` 重新验证。key 必须 `state=ACTIVE`、根非 `REVOKED`、`usages` 与 root `usages` 匹配；ATTESTATION 用途要求 key `usages` 精确等于 `["ATTESTATION"]`；CONTENT 用途要求包含 `CONTENT`。
- 验签复用冻结 `verify_compact_jws`、PKCS#8 公钥解析与快照 `_window`/`_resolve_key` 同款规则；错用途、错 kid、篡改签名/载荷、非 allowlist header、REVOKED/过期 key 均以 `unauthenticated`/`integrity_error`/`snapshot_stale` 拒绝。
- `sign_policy_bundle_body`、`sign_policy_head_body`、`sign_checkpoint_body` 接受多个 signer（按 `kid` 规范排序、拒绝重复或未知 kid），签名后立即用冻结 verifier 自检；`verify_policy_bundle_signatures`、`verify_policy_head_signatures`、`verify_checkpoint_signatures` 返回首个通过验证的 `kid`。

## 配置

`foundation_core.policy.config` 暴露 `PolicyConfig`、`PolicyLimits`、`load_profile` 与 `load_policy_config`：

- `FOUNDATION_POLICY_PROFILE` 必须显式设为 `isolated-local` 或 `production`；数据库配置继续使用 `FOUNDATION_DB_*`，且 `FOUNDATION_DB_USER` 只能是 `foundation_core_app`（不新增 DB 角色；明文 `FOUNDATION_DB_PASSWORD` 被拒绝，口令只经 `FOUNDATION_DB_PASSWORD_FILE` 读取）。
- `FOUNDATION_POLICY_TRUST_DOMAIN`、`FOUNDATION_POLICY_COMPILER_OWNER`（Foundation id）、`FOUNDATION_POLICY_COMPILER_VERSION`（必须为 `rbac-to-policy.v1`）与 `FOUNDATION_POLICY_COMPILER_REVISION`（正整数 uint64）必须显式提供。
- `isolated-local` 必须同时配置 `FOUNDATION_POLICY_CONTENT_SIGNER_KEY_FILE`/`FOUNDATION_POLICY_CONTENT_SIGNER_KID` 与 `FOUNDATION_POLICY_ATTESTATION_SIGNER_KEY_FILE`/`FOUNDATION_POLICY_ATTESTATION_SIGNER_KID`；`production` 禁止配置本地 signer 文件，且 compile/publish 直接 fail-closed。
- 编译/窗口上限：`FOUNDATION_POLICY_MAX_BUNDLE_BYTES`（默认 16777216）、`FOUNDATION_POLICY_MAX_WINDOW_MS`（默认 30 天）、`FOUNDATION_POLICY_MAX_STALE_MS`（默认 300000）、`FOUNDATION_POLICY_MAX_RULES`（默认 4096）与 `FOUNDATION_POLICY_MAX_EFFECTIVE_ACTIONS`（默认 4096），越界均 `configuration_error`。`PolicyConfig.redacted()` 不回显口令或私钥路径。

## 服务

`foundation_core.policy.service.PolicyService(config)` 是内部事务入口：

- `put_rbac_input(spec, *, expected_input_revision=None)`：校验并规范化一个 scope 的 RBAC 输入，按 scope 追加 `input_revision`。相同规范化内容返回幂等重放；不同内容追加新 revision；`expected_input_revision` 为 0 表示期望尚无输入；不匹配为 `revision_conflict`。`rbac_input` 只包含闭合 `{scope, role_definitions, role_bindings}` 与 `resource_attribute_type_map`。
- `compile(spec)`：在只读 `READ ONLY` 事务中解析 TrustBundle、按 revision 或 inline 加载 RBAC 输入、执行编译、自验证、provenance 验证与内容签名验证，返回 `CompiledBundle`（bundle、digests、fragments、normalized RBAC inputs、provenance proof、verified kid）；不写任何表。
- `publish(spec, *, expected_head_revision=None)`：单事务 `READ COMMITTED`，先取 `foundation_policy.policy_scope_lock_key(scope_key)` advisory lock，再加载 TrustBundle、持久化 inline RBAC 输入（幂等或追加）、编译签名、校验 head/checkpoint 状态并原子写入 compiler revision、fragments、policy revision、signed checkpoint 与 head（insert 或 `head_revision` CAS update）。
  - 首次发布必须 `policy_revision=1`、`head_revision=1`；已有 head 时新内容必须 `policy_revision = 当前 + 1` 且 `head_revision = 当前 + 1`；同 `policy_revision` 异 `content_digest`、回退、跳级或旧 `expected_head_revision` 均为 `revision_conflict`。
  - 相同 `policy_revision`/`content_digest`/canonical bytes 的重放（即使携带较旧 expected head）返回 `replayed=true`、`head_changed=false`，不产生新行或新 head；`expected_head_revision` 校验在重放判定之后。
  - `policy_heads` 由 advisory lock 与数据库触发器共同强制单调：`head_revision` 精确 +1、`policy_revision` 精确 +1 或 tombstone 保持（同 `policy_revision` 时 content/compiler/dependencies/composition 不可变）、`rbac_compiler_revision` 与 `revocation_cursor` 不可回退、`updated_at` 不可回退。
  - 每个 head revision 对应一个 append-only 签名 `policy_recovery_checkpoints` 行；checkpoint 链强制 `checkpoint_revision`、`policy_head_revision`、`policy_revision` 连续单调与 tombstone 字段不变。
- `get_head(scope, *, effective_now=None)`：app 只读事务回读 `canonical_bytes`，重新解码并核对列值与 canonical JCS，执行冻结 `policy_head_validate`（value only）、签名验证、关联 revision 的冻结 `policy_bundle_self_validate`/内容签名验证与 head/bundle 绑定；不存在返回 `None`。
- `verify_recovery(scope, *, effective_now=None)`：回读 head、全部 checkpoint 与当前 revision；校验 checkpoint 链、digest、签名与最新 checkpoint→head 绑定；从持久化 fragments、primary RBAC inputs、`input_windows`、`manifest_actions`、`resource_attribute_types`、`resource_attribute_type_map`、`available_features` 与 `effective_now` 重新执行冻结 `policy_bundle_compile` 与 `policy_bundle_provenance_validate`，要求重建 `content_digest`、body 字节、provenance proof 与 proof digest 与持久化行/head/checkpoint 精确一致；任一不一致立即 `integrity_error`/`unauthenticated` fail-closed，不得只凭 `policy_revision` 或 `rbac_compiler_version` 重建。
- `provenance_validate(context, *, trust_bundle, effective_now=None)`（或模块级 `validate_provenance_value`）：对 `PolicyBundleValidationContext` 执行冻结 provenance 校验，并按 TrustBundle 验证 bundle 内容签名，返回 proof、proof digest 与 verified kid。

`PolicyError` 的内部 `code` 仅属于 `invalid_request`、`integrity_error`、`revision_conflict`、`snapshot_stale`、`forbidden`、`unauthenticated`、`configuration_error`、`database_error`；这不是公开错误码承诺。数据库异常只保留安全 SQLSTATE 摘要（必要约束失败映射为 `integrity_error`）。

## 持久化模型

迁移 `0006_policy_compiler.sql` 新增 `foundation_policy` schema：

- `rbac_compiler_revisions(compiler_owner, compiler_version, compiler_revision, definition_digest, canonical_bytes, created_at)`：全局表（无 tenant 列），append-only，插入时以 advisory lock 强制同 owner/version 的 revision 严格递增。
- `policy_rbac_inputs(scope_key, input_revision, rbac_input_digest, canonical_bytes)`：规范化后的闭合 `{scope, role_definitions, role_bindings}`，append-only，主键 `(scope_key, input_revision)`。
- `policy_fragments(scope_key, policy_revision, rbac_input_revision, rbac_input_digest, fragment_digest, canonical_bytes)`：每个源 scope 的不可变 `PolicyFragment`，append-only；复合外键绑定到对应 RBAC input。
- `policy_revisions(scope_key, policy_revision, content_digest, rbac_input_digest, composition_digest, manifest_set_digest, compiler 四元组, policy_dependencies, input_windows, manifest_actions, resource_attribute_types, resource_attribute_type_map, available_features, provenance_proof, provenance_proof_digest, not_before, valid_until, max_stale_ms, effective_now, canonical_bytes)`：不可变 `PolicyBundle` 与完整重建上下文（D-FS03-04 平台完整校验 proof 证据），append-only；唯一 `(scope_key, policy_revision, content_digest)`。
- `policy_heads(scope_key, head_revision, policy_revision, content_digest, compiler 字段, composition_digest, policy_dependencies, revocation_cursor, updated_at, head_digest, head_signatures, canonical_bytes)`：每 scope 一行，允许受触发器约束的 UPDATE（单调与 tombstone 规则），禁止 DELETE；FK 绑定到 `policy_revisions`。
- `policy_recovery_checkpoints(scope_key, checkpoint_revision, policy_head_revision, policy_revision, content_digest, compiler 字段, composition_digest, policy_dependencies, revocation_cursor, created_at, checkpoint_digest, signatures, canonical_bytes)`：append-only 签名检查点，主键 `(scope_key, checkpoint_revision)`、唯一 `(scope_key, policy_head_revision)`。

`PolicyHead` 字段与冻结 schema 一致；`revocation_cursor` 在 S1 固定为 `rev:<scope_key>:0`（撤销事实与推进归 S2）。内部 checkpoint 文档闭合字段为 `{schema, contract_version, scope, checkpoint_revision, policy_head_revision, policy_revision, content_digest, rbac_compiler_owner, rbac_compiler_version, rbac_compiler_revision, composition_digest, policy_dependencies, revocation_cursor, created_at, digest, signatures}`，`digest` 以 `omni.foundation.policy-recovery-checkpoint.v1` 覆盖去除 `digest`/`signatures` 的 body，`signatures` 由 CONTENT key 对 canonical body 签名（`typ=omni-policy-recovery-checkpoint+jws`）。这是内部对象，不增加公开 Wire 模型。

## CLI

安装 `foundation-core` 后提供内部命令 `foundation-policy`：

```text
foundation-policy rbac put --input FILE [--expected-input-revision N]
foundation-policy compile --input FILE
foundation-policy publish --input FILE [--expected-head-revision N]
foundation-policy head --scope-type GLOBAL|TENANT|CALLER [--tenant-id T] [--caller-id C] [--now TIME]
foundation-policy checkpoint verify --scope-type GLOBAL|TENANT|CALLER [--tenant-id T] [--caller-id C] [--now TIME]
foundation-policy provenance validate --input FILE --trust-bundle FILE [--now TIME]
```

`rbac put`/`compile`/`publish`/`head`/`checkpoint verify` 读取 `load_policy_config` 的完整配置；`provenance validate` 与 `foundation-trust validate` 相同，只要求显式 `FOUNDATION_POLICY_PROFILE`，不连接数据库。JSON 输入文件使用 `O_NOFOLLOW`、普通文件、有界大小与严格 UTF-8 JSON 解析（重复对象键、非法 UTF-8、越界数值均 `invalid_request`）。GLOBAL 禁止 `--tenant-id`/`--caller-id`，TENANT 需要 `--tenant-id` 且禁止 `--caller-id`，CALLER 二者均需要。成功输出单行稳定 JSON 到 stdout 并退出 0；`configuration_error` 输出安全 JSON 到 stderr 并退出 2，其余内部策略拒绝退出 1。CLI 不是网络服务，也从不从命令行接受私钥或密码值。

## 未覆盖边界

本切片不实现 HTTP/API、Registration/Manifest 持久化与生命周期、撤销日志/`RevocationPage`、`SnapshotContent`/`PolicyAttestation`/`NonceStore`/bootstrap、SDK 修改、生产 KMS/HSM/TLS/HA/PITR/SLO、审批运行时/OA、Grant/Permit 或 `policy_decision` 在线求值（`LocalPep` 仍唯一归属 FS-03）。空 bundle/tombstone 撤销路径因冻结 `policy_bundle_compile` 拒绝空组合而保持 fail-closed 并留待 S2/契约裁决。SDK 侧完整 `PolicyBundleValidationContext` proof 消费保持 UNCOVERED（D-FS03-04）；`foundation_core_app` 的 tenant setting 只控制 RLS 可见性，不构成调用者认证。
