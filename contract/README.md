# Foundation Contract

本包从 `docs/design/foundation/wire-contract.md` 的 `foundation-contract` 机器块生成闭合 JSON Schema 2020-12、OpenAPI 3.1 components、catalog 和语言中立向量。当前交付仍是 FC 的局部契约集合，不是完整线对象、真实 Foundation Core 或 SDK GA。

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
uv run --project contract --frozen pytest contract/tests
```

Wire Markdown 机器块是唯一机器输入。生成器同时维护 Wire 中 `BEGIN/END GENERATED: foundation-contract` 标记之间的片段；`--check` 只检测 source、生成片段、制品 hash、缺漏和额外文件，不写回。禁止手改 `contract/generated` 或生成片段来绕过生成器。

## RegistrationFacts 局部 API

`foundation_contract.semantics.validate_registration_facts` 是纯函数，接收：

- `value`：只含 `{manifest,workload}` 的闭合 RegistrationFacts；不包含 `microfrontends`，也不私加 `schema` 或 `contract_version`。
- `expected_manifest_digest`：目标 `EffectiveActionDescriptor.manifest_digest` 的显式绑定。
- `expected_workload_id`：请求 workload 的显式绑定。
- `registration_facts_digest`：`FenceAttestation.component_digests` 中对应的 exact component。
- `execute`：`False` 对应 `registration_facts_read`，`True` 对应 `registration_facts_execute`。

三个显式绑定输入不进入 RegistrationFacts 线对象或其 digest。摘要固定为 `SHA-256("omni.foundation.registration-facts.v1" || 0x00 || RFC8785(value))`，并编码为 `sha256:<64 lowercase hex>`。成功返回 `RegistrationFactsValidation(value, canonical, digest)`；`canonical` 是整个闭合对象的 RFC 8785 bytes。失败抛出带稳定 `error_code` 的 `ContractError`，不返回部分 canonical/digest。

Manifest 的 `ACCEPTED`、`ACTIVE`、`DISABLED`、`REVOKED` 都是 Contract 1.0 初始全集的合法线值；workload 仍只有 `ACTIVE`、`DISABLED`、`REVOKED`，没有 `ACCEPTED`。read 接受所有合法状态，execute 仅允许双方 `ACTIVE`。

| 情况 | 错误码 |
| --- | --- |
| 非闭合对象、未知/缺失状态、额外字段、revision 或绑定参数语法错误 | `invalid_request` |
| 格式合法的 exact digest 不符、Manifest/action 或 workload/request 错配 | `integrity_error` |
| 合法但非双方 ACTIVE 的执行 | `forbidden` |

`contract/generated/vectors/registration-facts.json` 含 25 条向量（7 accepted / 18 rejected），覆盖上述分类、四态读取、仅 ACTIVE 执行、workload `ACCEPTED` 负例、microfrontends/嵌套额外字段和 digest/绑定错配。每条向量都声明禁止 `business_write`、`grant_consumption`、`permit_issuance`、`success_audit`、`external_send`；read/execute 正例分别独立给出 `canonical_hex` 与 `digest`。

## 兼容与未覆盖边界

`RegistrationFacts.manifest.state=DISABLED` 是未冻结 Contract 1.0 初始全集的缺漏修正：`contract_version` 保持 `1.0`、`reader_minor`/`min_reader_minor` 保持 0，既有 feature 集不变，不建立 `DISABLED -> REVOKED` 映射、状态默认值或兼容层。当前没有真实已发布 RegistrationFacts 数据或 GA 消费者，因此没有数据迁移；若发现反证，必须停止该路径并重新进行兼容决策。

`registration_revision` 的首次分配值、并发和恢复分配规则仍是 UNCOVERED。显式 revision 的 schema 和 golden 只证明语法与摘要，不选择首值 0/1 或生产分配算法。真实 RegistrationFacts 组件、生产 Fence/Core/TrustBundle、完整其他线对象、完整 OpenAPI paths、完整 L2/L3、生产消费者和 GA 均未由本局部切片覆盖。
