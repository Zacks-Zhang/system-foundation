# Foundation Python SDK（Contract 1.0 局部切片）

本包提供 Python 3.12 的只读契约类型、JCS/摘要、WorkloadRegistrationDescriptor 与 RegistrationFacts 校验。当前不是完整 SDK GA，不包含真实 Fence/Core、生产 TrustBundle、注册状态分配或本地 PEP。

## 安装与生成

在仓库根目录使用锁文件创建开发环境：

```bash
uv sync --project sdks/python --frozen
uv run --project sdks/python --frozen foundation-sdk-generate \
  --catalog contract/generated/catalog.json
uv run --project sdks/python --frozen foundation-sdk-generate \
  --catalog contract/generated/catalog.json --check
```

线类型只能从上述 catalog 及其 digest 绑定的 JSON Schema 生成。不要手改 `src/foundation_sdk/_generated`，也不要在业务代码中另建线对象默认值。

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

## Descriptor 公共 API

既有 `validate_descriptor`、`descriptor_digest`、`canonicalize`、`parse_json`、`check_compatibility`、`map_error` 以及 workload JWS 签名/验签 API 保持可用。JWS 测试信任视图只用于 golden vectors，不是生产 TrustBundle 或 bootstrap。

## 示例与 L0 探针

默认示例遍历 manifest 四态，展示四态可读、仅 ACTIVE 可执行：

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

## 验证与未覆盖边界

```bash
uv run --project sdks/python --frozen pytest sdks/python/tests
```

真实 RegistrationFacts 服务、Fence/Core、生产信任材料、注册 revision 分配、PEP、完整其他线对象、L2/L3 互操作和 SDK GA 均为 UNCOVERED。
