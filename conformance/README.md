# S05 catalog-driven Policy/RBAC/DataScope cross-language L0

从仓库根目录执行：

```bash
uv sync --project conformance --frozen
uv run --project conformance --frozen pytest conformance/tests
bash conformance/run-l0.sh
bash conformance/check-isolation.sh
```

`run-l0.sh` 在启动任何 TypeScript probe 前进入 `sdks/typescript`，执行锁定安装和构建：`npm ci --ignore-scripts --no-audit --no-fund`、`npm run build`。随后 Python/TypeScript 对 catalog 中的每一种向量逐条执行，并比较 source expected、Python 和 TypeScript 三方结果。

`check-isolation.sh` 默认把当前 Python/TypeScript 源码复制到 OS 临时目录，构建 wheel、sdist 和 npm tarball，再从三个安装制品分别导入公共 API。也可以显式提供三种已有制品；三者必须同时设置：

```bash
export FC04A_PYTHON_WHEEL=/path/foundation_sdk-0.1.0-py3-none-any.whl
export FC04A_PYTHON_SDIST=/path/foundation_sdk-0.1.0.tar.gz
export FC04A_TS_TARBALL=/path/foundation-sdk-core-0.1.0.tgz
```

## Catalog、schema 与路由

当前 catalog 为 Contract 1.0、reader minor 0、catalog digest `sha256:968b973b5018dae944a52b21c8229d818345ebe023d4ad7e259471128a73461d`、catalog 文件 SHA-256 `sha256:e3c031a35c1de5fb690c815c68e56fed87a29cae2a58e436068ab8695d48b2e5`、Wire SHA-256 `sha256:30659f2210756f223f2e4a8bbb364ed0de42eecf93b16916fefc79bd11c10de1`、OpenAPI SHA-256 `sha256:0f5212d1d9d016ded2155857a4705c253ff8d2bb2409d436f492fe8cf82d256a`、Policy 向量 SHA-256 `sha256:b0b2a3689759c341dfab4fba1a3e479a281318ec667a2ce227c3dcab35e9285e`。Catalog 为 63 份 JSON Schema（61 个顶层 object）、10 个向量文件、74 个 artifacts（连同 catalog 共 75 个生成 JSON 文件）；63 个 schema 均有唯一 title。

Runner 会独立校验：

- Wire source 的实际 SHA-256 与 catalog `source.sha256` 一致。
- catalog artifact identities 经 RFC 8785 JCS 和 SHA-256 重算后等于声明的 catalog digest。
- 74 个制品的实际摘要、唯一 path/source ID、63 个 schema 的 catalog binding、OpenAPI `info` 与全部 component binding。
- OpenAPI 的 63 个 components 逐个通过 `Draft202012Validator.check_schema`；所有 components 均不得保留 `$id`，全部根 `$ref` 必须可解析。
- 10 个向量文件 envelope 的 catalog/contract/vector version 与 `source_id`，以及跨文件全局唯一 vector ID。

路由只按 catalog `source_id` 和 operation capability 选择，未知 source、operation 或错配组合立即失败：

| `source_id` | 适配器 |
| --- | --- |
| `vectors.problem.v1` | 专用 Problem 正负响应适配器 |
| `vectors.registration-facts.v1` | Python `examples/registration-facts` 公共探针；Node `dist/conformance.js` |
| `vectors.manifest.v1` | `examples/manifest` 公共入口，Python/Node 双探针 |
| `vectors.identity-context.v1` | `examples/identity-context` 公共入口，Python/Node 双探针 |
| `vectors.context-envelope.v1` | Python `examples/context-envelope` 公共入口；Node `dist/conformance.js` |
| `vectors.policy.v1` | Python `examples/policy.py` 与 TypeScript `examples/policy.mjs` 公共入口 |
| 其余四个已知历史 source | `foundation_sdk.conformance_probe` / `dist/conformance.js` |

输出按 operation 闭合：普通 operation 为五字段；JWS 为七字段；`manifest_submission` 增加 `status`；`approval_request_derive` 增加 operation/payload 双 digest；身份 operation 使用各自投影；`context_envelope_validate` 增加 `jti`、raw envelope digest、request binding digest、scope digest 和实际 `kid`；Policy operation 分别输出 scope rank、canonical bytes/digest、fragment/bundle material、Decision/matched rule/constraints 或 head digest；Problem 使用独立四字段响应投影。拒绝结果不得保留 canonical bytes、digest、派生 digest、scope、jti、Decision 或验签投影。

## 实际计数

当前 10 个文件共执行 487 条唯一向量（130 accepted / 357 rejected）；其中 Policy 92 条（32 accepted / 60 rejected），其余为历史回归、Manifest、身份和 Context 域。第 3 轮相对 Policy 第 2 轮新增 16 条，accepted +7、rejected +9。

| 域 | 向量 | accepted | rejected |
| --- | ---: | ---: | ---: |
| 历史六文件回归 | 170 | 41 | 129 |
| T01 RegistrationFacts | 25 | 7 | 18 |
| S02 Manifest/Resource/Action/URN | 103 | 27 | 76 |
| S03 Principal/Execution/Assertion/Delegation | 64 | 14 | 50 |
| S04 ContextEnvelope/Scope/Invocation/RequestBinding/Replay-Nonce/Async | 58 | 16 | 42 |
| S05 Policy/RBAC/AST/DataScope | 92 | 32 | 60 |

历史回归继续覆盖 JCS、兼容性、Problem、RegistrationFacts 和 Descriptor JWS。S02 保留 Manifest、effective category、审批提升、URN/namespace 和 submission 行为；S03 保留 UTC 毫秒、registered crit/base64、四种 RegistrationFacts 状态、identity trust 三元事实、逐 proof workload 绑定、Principal/Execution/ActorContext、ActorAssertion、ExternalSubject、FieldProjection 与 Delegation 的既有验证。`registration_revision` 首值、并发和恢复分配规则仍未选择。

S04 的 58 条覆盖：规范化 method/path/query/header/body 字节与 content-type 绑定；重复、敏感、认证 token alias 或 structural credential header name、重复 query、body/header 篡改、1026-byte contentType、缺失 content-type 和 canonicalization 错配拒绝；ResourceFacts、collection/instance、最小字段投影和 scope attenuation；ActionInvocation 只接受已验签 Envelope 产生的 `VerifiedAuthorizationScope` seal，拒绝裸 scope/self-reported write；封闭 ContextEnvelope、真实 Ed25519 验签、camelCase private-key alias、extension 内 structural credential key、NumericDate overflow、无身份复制/凭证/自摘要；LOCAL_READ 的 jti 消费、重复或错绑拒绝、store unavailable；nonce 与 jti owner 字段分离；`async_context_validate` 保持纯记录验签，`async_context_restore` 必须提供当前 Actor/non-null current actor，并拒绝 delegation/assertion 从 null 变为 non-null、session revision 漂移、delegation remaining depth 漂移、派生 `scope_digest`、凭证、过期 continuation 和错 owner/key。所有 context trust inputs 明确 `test_only=true` 且 `production_trust_bundle=UNCOVERED`；context golden marker 摘要为 `sha256:3a1bf58e82a2100f2df39f8dd2dd6f98501a39ff21ccf4296323929ff12674b9`。

Policy 向量覆盖 PolicyScope 三态、未知/额外字段、PolicyExpr 白名单/类型/AND 规范化/深度和运行预算、DataScope digest/字段/mapping/feature/查询前编译、DelegationGrant 约束与摘要成对、PolicySource/Composition/RBACInputs re-preimage、RBAC role/binding revision 与非 ACTIVE 过滤、GLOBAL→TENANT→CALLER 合成/跨 scope 泄漏/DENY 优先、PolicyBundle 的依赖/composition/RBAC digest、PolicyDecision 的 approval-not-allow/no-rules/error-deny、PolicyHead 同 revision 冲突/回退/检查点，以及 AuthorizationScope DataScope digest/单边 null。审查负例覆盖 DIRECT source digest、冲突 RBAC、canonical ordering、dependency scope、manifest-set、feature closure、scope/compiler head 单调、显式发布时间、运行期非规范 AST、null tenant selector、unordered feature/input closure 与 dispatcher 缺字段。第 3 轮新增 `STRING_SET` 完整元素 JCS 排序/逆序规范化、DataScope feature 精确推导、fragment 重复 identity、inactive binding stale revision、`PolicyCompileInput` 双字段及其类型校验。

报告写入 `conformance/reports/l0-report.json`，包含 catalog/source/artifact digest、schema inventory、OpenAPI 摘要、各域计数、context test profile、逐 operation 三向结果和 UNCOVERED。报告文件由 `report.schema.json` 校验。报告目录被忽略，不提交本机路径或临时结果。

## 制品隔离

`check-isolation.sh` 检查源码与三种归档中的生产依赖、文件名、公开导出、schema title、验签调用和内容边界。wheel、sdist、npm tarball 三个隔离消费者分别执行 92 条 Policy 向量，每端必须得到 32 accepted / 60 rejected；同时保留历史、T01、S02、S03 和 S04 向量回归及独立 test-only Descriptor JWS golden。三个消费者都从安装制品的公共入口执行 Policy/RBAC/DataScope，不能从源码模块或 conformance 进程借用实现。

TypeScript 的 `scripts/check-package.mjs` 只负责 npm tarball 文件集、公共导出和 Manifest/身份/Context consumer；它不执行 Policy 向量。Policy 的三制品覆盖只以本目录的 `check-isolation.sh` 输出为准。

归档不得含 conformance runner、测试向量、测试私钥、test-only trust root、远程取钥、contract generator、关闭验签开关、AllowAll PEP 或 fake Foundation 生产组件。Python wheel/sdist 必须含 `policy.py`、context 模块和对应生成 schema；npm tarball 必须含 `dist/policy.js`、`dist/policy.d.ts`、context 产物及生成模块中的 S05/S04 schema。Python 与 TypeScript context 模块必须保留真实 Ed25519 验签调用，Policy 归档不得包含 AllowAll 或跳过预算/摘要的旁路。隔离报告写入 `conformance/reports/isolation-report.json`。

## 覆盖边界

通过只说明当前记录制品上的公共 SDK L0 行为。真实 Policy 服务、持久策略 DB/cache、真实业务 DataScope 数据源/SQL 执行器、Trust/Snapshot/Fence/Approval 生产语义、HTTP 生产服务、真实传输、真实 IdP/TrustBundle、持久 Replay/Nonce、Postgres、Collector、完整 L2/L3、部署、安全与性能验证、供应链准入、生产准入和 GA 均未完成。本结果不得外推为 FC-ALL、FS-00、FP-00、Core/SDK GA 或 OP261 完成。
