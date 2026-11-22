# Foundation Contract 1.0 迁移与兼容说明

## RegistrationFacts 初始全集修正

本次变更是**未冻结 Contract 1.0 初始全集的缺漏修正**，不是已发布契约的 minor 升级。权威设计原来已要求 `RegistrationStateRecord` 表达 `DISABLED`，fresh 二次检查也要求拒绝该状态，但 `RegistrationFacts.manifest.state` 漏列了它。当前没有真实已发布的 RegistrationFacts 数据、GA 消费者、Release 或 tag，因此直接在初始全集中闭合定义，**没有既有 RegistrationFacts 数据迁移**。

该前提是实施和审查的阻塞条件。一旦发现真实已发布 RegistrationFacts 数据或 GA 消费者，必须立即停止受影响路径并重新进行兼容决策，不得继续套用本说明，也不得用私有映射或兼容层掩盖差异。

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

正式生成和跨语言 L0 已复算：RegistrationFacts 切片为 25 条（7 accepted / 18 rejected），与既有 145 条合计为 170 条（41 accepted / 129 rejected）。Python wheel、Python sdist 和 npm tarball 的三个隔离消费者也分别执行了同一组 25 条公共 API 向量。

## 验证与回退

安装、生成、漂移检查和 Contract 测试：

```bash
uv sync --project contract --frozen
uv run --project contract --frozen foundation-contract generate --source docs/design/foundation/wire-contract.md --output contract/generated
uv run --project contract --frozen foundation-contract generate --source docs/design/foundation/wire-contract.md --output contract/generated --check
uv run --project contract --frozen pytest contract/tests
```

双 SDK 生成/测试和跨语言 L0 使用根 [README](../../README.md) 与 [CONTRIBUTING](../../CONTRIBUTING.md) 中的完整命令；示例入口为 `sdks/python/examples/registration-facts.py` 和 `sdks/typescript/examples/registration-facts.mjs`。回退本变更时必须从同一 Wire 源重新生成并复核完整生成 diff，不能只还旧 catalog digest 或部分制品。

## 仍未覆盖

`registration_revision` 的首次分配值、并发和恢复分配规则仍为 **UNCOVERED**。显式 revision 的 schema/golden 只证明语法与摘要，不选择首值 0/1、默认值或生产分配算法，并继续阻断生产注册分配。

真实 RegistrationFacts 组件、Fence/Core、生产 TrustBundle、注册分配、PEP、完整其他线对象和 OpenAPI paths、生产消费者、完整 L2/L3 与 GA 均不在本局部切片内。L0 结果不能替代这些证据。
