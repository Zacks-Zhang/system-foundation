# S03 catalog-driven identity cross-language L0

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

`run-l0.sh` 从 `contract/generated/catalog.json` 推导全部制品与实际计数。当前 catalog 为 Contract 1.0、reader minor 0、catalog digest `sha256:24f68fd533bfd784b8b04b50ed2a179cd8a4e1fc7418c4ee26d2132f61c0ffa2`、catalog 文件 SHA-256 `sha256:723f85777a1000458a71384c9a0998f367a5824c3823b3b8a137ee0b86a036f8`、OpenAPI SHA-256 `sha256:a1adaccb6946eae0f2c480c58c145a57349e602bb006ac9ca17467b13fc02a90`、identity 向量 SHA-256 `sha256:da40f5a833fcf46230695e5ac26249df5ae6602dd1175bf03ff3b5ce96328b57`。Catalog 包含 37 个 JSON Schema、8 个向量文件和 1 个 OpenAPI，共 46 个制品。Runner 会独立校验：

- Wire source 的实际 SHA-256 与 catalog `source.sha256` 一致。
- catalog artifact identities 经 RFC 8785 JCS 和 SHA-256 重算后等于声明的 catalog digest，不再绑定某一 S02 known answer。
- 46 个制品的实际摘要、唯一 path/source ID、37 个 schema 的 catalog binding、OpenAPI `info` 与全部 component binding。
- OpenAPI 的 37 个 components 逐个通过标准 `Draft202012Validator.check_schema`；其中 28 个包含非空本地 `$defs`，所有 components 均不得保留 `$id`，含非空 fragment 的 `$id`、非法 schema 关键字、不可从 OpenAPI 文档根解析的 `$ref` 或 component 内 `#/$defs/...` 引用直接失败。
- 8 个向量文件 envelope 的 catalog/contract/vector version 与 `source_id`，以及跨文件全局唯一 vector ID。

路由只按 catalog `source_id` 和 operation capability 选择，未知 source、operation 或错配组合立即失败：

| `source_id` | 适配器 |
| --- | --- |
| `vectors.problem.v1` | 专用 Problem 正负响应适配器 |
| `vectors.registration-facts.v1` | Python `examples/registration-facts` 公共探针；Node `dist/conformance.js` |
| `vectors.manifest.v1` | `examples/manifest` 公共入口，Python/Node 双探针 |
| `vectors.identity-context.v1` | `examples/identity-context` 公共入口，Python/Node 双探针 |
| 其余四个已知历史 source | `foundation_sdk.conformance_probe` / `dist/conformance.js` |

输出按 operation 闭合：普通 operation 为五字段；JWS 为七字段；`manifest_submission` 增加 `status`；`approval_request_derive` 增加 `operation_digest` 和 `payload_digest`；`actor_context_validate` 增加 actor/execution digest；`actor_assertion_verify` 增加验签后 reference、三个绑定 digest 与实际 `kid`；`delegation_validate` 增加 chain digest/refs/depth；Problem 使用独立四字段响应投影。拒绝结果不得保留 canonical bytes、digest、submission status、Approval 派生 digest、身份 reference/digest、委托投影或 JWS 输出。

## 实际计数

当前 8 个文件共执行 335 条唯一向量，其中 81 accepted、254 rejected；source expected、Python 和 TypeScript 三方逐条比较。

| 域 | 向量 | accepted | rejected |
| --- | ---: | ---: | ---: |
| 历史六文件回归 | 170 | 41 | 129 |
| T01 RegistrationFacts | 25 | 7 | 18 |
| S02 Manifest/Resource/Action/URN | 103 | 27 | 76 |
| S03 Principal/Execution/Assertion/Delegation | 62 | 13 | 49 |

历史回归继续覆盖 JCS、兼容性、Problem、RegistrationFacts 和 Descriptor JWS。S02 的 103 条覆盖 Manifest 与全部闭合嵌套对象、ManifestSet、declared/effective category、强制审批提升、ApprovalRequestOperation/Payload 双 digest、submission status、URN/namespace 字节规则及拒绝无派生。S03 的 62 条覆盖稳定 PrincipalContext digest、完整 ExecutionContext preimage、ActorContext、ActorAssertion body-only digest、实际 key 验签后的 reference 单向合成、ExternalSubject/FieldProjection（含 Authorization header、Basic、裸授权、前导空白 JWT、空字段名与超长字段名拒绝）、DelegationGrant/Chain 的 issuer/audience/根主体绑定/时间/深度/action/resource/字段衰减和当前状态拒绝；opaque extension 内数组成员保持原序。所有 identity trust inputs 明确 `test_only=true` 且 `production_trust_bundle=UNCOVERED`。S02 与 S03 均不选择 `registration_revision` 首值、并发或恢复分配规则。

报告写入 `conformance/reports/l0-report.json`，包含 catalog/source/artifact digest、schema inventory（37 个 schema、36 个顶层 object schema、37 个唯一 title）、三方向量结果、operation/domain 汇总、历史与专项精确计数及每个 operation 的三方样本；实际报告由 `report.schema.json` 校验。报告目录被忽略，不提交本机路径或临时结果。

## 制品隔离

`check-isolation.sh` 检查源码与三种归档中的公开导出、生产依赖、文件名和内容边界。wheel、sdist、npm tarball 三个隔离消费者都执行完整 T01 回归、全部 103 条 Manifest 向量和全部 62 条 identity 向量；identity 每端必须得到 13 accepted / 49 rejected，验证 stable principal、完整 execution、ActorAssertion reference 单向合成、issuer/kid/digest 错绑、原始凭证拒绝、opaque extension 数组原序以及 delegation 只衰减/当前撤销。每端还执行 25 条 RegistrationFacts 向量和独立 test-only Descriptor JWS golden。

归档不得含 conformance runner、测试向量、测试私钥、test-only trust root、远程取钥、contract generator、关闭验签开关或 fake Foundation 生产组件。npm tarball 必须实际含 `dist/manifest.js`、`dist/identity-context.js` 及对应 `.d.ts`；Python wheel/sdist 必须实际含 `manifest.py` 与 `identity_context.py`。身份模块必须保留真实 Ed25519 验签调用，绕过验签负例必须使隔离检查失败。隔离报告写入 `conformance/reports/isolation-report.json`。

## 覆盖边界

通过只说明当前记录制品的公共 SDK L0 行为。Envelope、AuthorizationScope、完整 PolicyExpr/DataScope、Trust、Fence、Approval 实装和 HTTP、Event、Audit、Usage 全量路径仍为 **UNCOVERED**；`extensions`/`evidence_extensions` 的外部 namespace 注册权威校验仍未交付；真实 IdP、Foundation/Fence/Core、生产 TrustBundle/bootstrap、当前身份/撤销持久化、注册分配、完整 L2/L3、生产部署、安全、性能、灾备、供应链准入、生产准入和 GA 均未完成。本结果不得外推为 FC-ALL、FS-00、FP-00、Core/SDK GA 或 OP261 完成。
