# S02 catalog-driven Manifest cross-language L0

从仓库根目录执行：

```bash
uv sync --project conformance --frozen
uv run --project conformance --frozen pytest conformance/tests
bash conformance/run-l0.sh
bash conformance/check-isolation.sh
```

两个运行入口默认把当前 Python/TypeScript 源码复制到 OS 临时目录，构建 wheel、sdist 和 npm tarball，再从三个安装制品分别导入公共 API。也可以显式提供三种制品；三者必须同时设置：

```bash
export FC04A_PYTHON_WHEEL=/path/foundation_sdk-0.1.0-py3-none-any.whl
export FC04A_PYTHON_SDIST=/path/foundation_sdk-0.1.0.tar.gz
export FC04A_TS_TARBALL=/path/foundation-sdk-core-0.1.0.tgz
```

`run-l0.sh` 在启动任何 TypeScript probe 前进入 `sdks/typescript`，执行锁定安装和构建：`npm ci --ignore-scripts --no-audit --no-fund`、`npm run build`。`set -euo pipefail` 使安装或编译失败立即中止，不会继续到 Python probe；`examples/manifest.mjs` 因而可安全导入最新 `dist/index.js`。对应单测校验两条 npm 命令存在、位于 L0 Python 命令之前，并确认 TypeScript source 目录存在。

## Catalog 与路由

`run-l0.sh` 从 `contract/generated/catalog.json` 推导全部制品与实际计数。当前 catalog 为 Contract 1.0、reader minor 0、catalog digest `sha256:38711c475a68858e7d4c3ced0b36e3d71a822966e9f522ef740451b99b66cac8`、catalog 文件 SHA-256 `sha256:5da721e24356dc6dd7931e75c1dd5613692cf72c3cba4f4a57dda0bb716fae90`，OpenAPI SHA-256 `sha256:98ad5fdc163869b7e3b8e82cf9573116254c35a36abea218a17a948a3b667fde`。Catalog 包含 26 个 JSON Schema、7 个向量文件和 1 个 OpenAPI，共 34 个制品。Runner 会独立校验：

- Wire source 的实际 SHA-256 与 catalog `source.sha256` 一致。
- catalog artifact identities 经 RFC 8785 JCS 和 SHA-256 重算后等于声明的 catalog digest 与 S02 基线。
- 34 个制品的实际摘要、唯一 path/source ID、26 个 schema 的 catalog binding、OpenAPI `info` 与全部 component binding。
- OpenAPI 的 26 个 components 逐个通过标准 `Draft202012Validator.check_schema`；其中 18 个包含非空本地 `$defs`，所有 components 均不得保留 `$id`，含非空 fragment 的 `$id` 和非法 schema 关键字直接失败。
- 7 个向量文件 envelope 的 catalog/contract/vector version 与 `source_id`，以及跨文件全局唯一 vector ID。

路由只按 catalog `source_id` 和 operation capability 选择，未知 source、operation 或错配组合立即失败：

| `source_id` | 适配器 |
| --- | --- |
| `vectors.problem.v1` | 专用 Problem 正负响应适配器 |
| `vectors.registration-facts.v1` | Python `examples/registration-facts` 公共探针；Node `dist/conformance.js` |
| `vectors.manifest.v1` | `examples/manifest` 公共入口，Python/Node 双探针 |
| 其余四个已知历史 source | `foundation_sdk.conformance_probe` / `dist/conformance.js` |

输出按 operation 闭合：普通 operation 为五字段；JWS 为七字段；`manifest_submission` 增加 `status`；`approval_request_derive` 增加 `operation_digest` 和 `payload_digest`；Problem 使用独立四字段响应投影。拒绝结果不得保留 canonical bytes、digest、submission status、Approval 派生 digest 或 JWS 投影。

## 实际计数

当前 7 个文件共执行 273 条唯一向量，其中 68 accepted、205 rejected；source expected、Python 和 TypeScript 三方逐条比较。

| 域 | 向量 | accepted | rejected |
| --- | ---: | ---: | ---: |
| 历史六文件回归 | 170 | 41 | 129 |
| T01 RegistrationFacts | 25 | 7 | 18 |
| S02 Manifest/Resource/Action/URN | 103 | 27 | 76 |

历史回归继续覆盖 JCS、兼容性、Problem、RegistrationFacts 和 Descriptor JWS。S02 的 103 条覆盖 Manifest 与全部闭合嵌套对象、ManifestSet、declared/effective category、强制审批提升、ApprovalRequestOperation/Payload 双 digest、submission status、URN/namespace 字节规则及拒绝无派生。新增负例固定 `module_namespace` 与事件类型同域及 publisher ownership 绑定、EventSchema 闭合属性位置、严格 `YYYY-MM-DDTHH:mm:ss.sssZ` 三位毫秒 UTC、reader minor/feature 兼容、Foundation action 最低风险、重复签名 `kid`、重复/可选 key thumbprint、Approval 空投影与 Hook 冲突。F-01 的五个 primitive property 值负例要求 `properties` 的每个值都是 schema 对象；F-02 的六个 full-segment 向量要求完整 `event_type` 匹配 `(?:[a-z][a-z0-9-]{0,62}\\.)+[a-z][a-z0-9-]{0,62}`，并在 `module_namespace` 下校验事件后缀，每段长度为 1..63 字节，首/中/尾不能为空或以数字开头。JWS protected header 允许 `crit:["b64"]` 与 `b64:true` 的已注册组合，拒绝 `b64:false` 和未知 crit 扩展；这不等同生产 TrustBundle 或密码学信任已完成。Policy/Hook 仅覆盖声明级契约，不表示策略引擎或 Hook 执行已实现。S02 不选择 `registration_revision` 首值、并发或恢复分配规则。

报告写入 `conformance/reports/l0-report.json`，包含 catalog/source/artifact digest、schema inventory（26 个 schema、25 个顶层 object schema、26 个唯一 title）、三方向量结果、operation/domain 汇总、历史与专项精确计数及每个 operation 的三方样本；实际报告由 `report.schema.json` 校验。报告目录被忽略，不提交本机路径或临时结果。

## 制品隔离

`check-isolation.sh` 检查源码与三种归档中的公开导出、生产依赖、文件名和内容边界。wheel、sdist、npm tarball 三个隔离消费者都执行完整 T01 回归和全部 103 条 Manifest 向量；每端都必须得到 27 accepted / 76 rejected，验证 submission status、Approval operation/payload digest、URN/namespace、module namespace ownership、EventSchema property 位置与 full-segment 文法，以及拒绝空派生。每端还执行 25 条 RegistrationFacts 向量和独立 test-only Descriptor JWS golden。

归档不得含 conformance runner、测试向量、测试私钥、test-only trust root、远程取钥、contract generator、关闭验签开关或 fake Foundation 生产组件。npm tarball 必须实际含 `dist/manifest.js`、`dist/manifest.d.ts`；Python sdist 必须实际含 `src/foundation_sdk/manifest.py`。隔离报告写入 `conformance/reports/isolation-report.json`。

## 覆盖边界

通过只说明当前记录制品的公共 SDK L0 行为。Context、Policy、Trust、Fence、Approval 实装和 HTTP、Event、Audit、Usage 全量路径仍为 **UNCOVERED**；真实 Foundation/Fence/Core、生产 TrustBundle/bootstrap、注册分配、完整 L2/L3、生产部署、安全、性能、灾备、供应链准入、生产准入和 GA 均未完成。本结果不得外推为 FC-ALL、FS-00、FP-00、Core/SDK GA 或 OP261 完成。
