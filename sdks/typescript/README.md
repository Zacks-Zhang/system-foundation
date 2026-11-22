# @foundation/sdk-core

FC-03C 的 Node.js Foundation 契约消费包。线类型、closed schema 常量和契约元数据均由 `catalog.json` 及其 catalog 指定的四份 JSON Schema 生成；不维护第二套手写字段模型。包内提供 RFC 8785、RegistrationFacts 读取与执行门禁、Descriptor digest、Ed25519 Compact JWS 签名与验签，以及 full Descriptor 的六字段绑定校验。

## 安装与配置

本包仍是 `private` 的 Contract 1.0 候选实现，未发布到 npm registry，也不是 SDK GA。仓库内开发使用 Node.js 22 或更高版本：

```sh
npm ci
npm run build
```

隔离消费时先构建并生成 tarball，再在业务侧安装：

```sh
npm pack --ignore-scripts
npm install /absolute/path/to/foundation-sdk-core-0.1.0.tgz
```

包不读取环境变量或全局配置。RegistrationFacts 的当前 action `manifest_digest`、已认证 `workload_id` 和 FenceAttestation 中的 `registration_facts_digest` 必须由调用方显式传入；生产签名事实、信任链和 Fence 获取仍由后续组件负责。

## 生成与检查

```sh
npm run generate
npm run generate:check
```

生成器默认读取仓库的 `contract/generated/catalog.json` 并写入 `src/_generated`。也可以显式指定输入和输出，用于独立复现比较：

```sh
node scripts/generate.mjs \
  --catalog ../../contract/generated/catalog.json \
  --out /tmp/foundation-sdk-generated
```

`--check` 比较完整期望文件集，手改、漏生成和额外文件都会失败，且检查过程不写文件。生成物记录原始 catalog 字节的 SHA-256、catalog 自身的 `catalog_digest`，以及每份 schema 的 catalog 路径和原始字节 SHA-256。每份 schema 的 `x-catalog-digest` 必须与 catalog 一致。

## 构建与测试

```sh
npm ci
npm run typecheck
npm test
npm run build
node scripts/check-package.mjs
```

测试逐一执行 catalog 指定的六份向量，共 170 条（41 条接受、129 条拒绝）。其中 Descriptor JWS 为 75 条，RegistrationFacts 为 25 条（7 条接受、18 条拒绝），同时覆盖读取与执行正负例。`dist/conformance.js` 是本地 probe：

```sh
node dist/conformance.js \
  --catalog ../../contract/generated/catalog.json \
  --vector ../../contract/generated/vectors/registration-facts.json
```

TypeScript 使用 NodeNext ESM 和 `tsc`，构建输出 `dist`，包含声明文件且不包含 source map。npm 生产 tarball 不包含 probe、test-only trust 适配器、生成器、测试、向量、fixture 或上游 contract 文件，也不暴露 conformance bin 或 export。`scripts/check-package.mjs` 使用真实 tarball 在空目录安装，并从外部输入测试私钥和本地 trust view 实际执行签名与验签。

## RegistrationFacts API

`RegistrationFacts` 线对象只有闭合的 `manifest` 和 `workload`，不包含 `microfrontends`，也不自行添加 `schema`、`contract_version` 或默认字段。生成类型和 `registrationFactsSchema` 来自唯一 catalog 输入。未冻结的 Contract 1.0 初始全集直接包含 manifest 四态，`min_reader_minor=0` 保持不变，不新增 feature、minor 版本或兼容映射。

```js
import {
  registrationFactsDigest,
  validateRegistrationFacts,
} from "@foundation/sdk-core";

const facts = {
  manifest: {
    publisher_id: "pub_example",
    module_id: "mod_example",
    manifest_revision: "42",
    manifest_digest: `sha256:${"1".repeat(64)}`,
    state: "ACTIVE",
  },
  workload: {
    workload_id: "wl_example",
    state: "ACTIVE",
    revision: "7",
  },
};
const options = {
  expectedManifestDigest: facts.manifest.manifest_digest,
  expectedWorkloadId: facts.workload.workload_id,
  registrationFactsDigest: registrationFactsDigest(facts),
};
const readable = validateRegistrationFacts(facts, options);
const executable = validateRegistrationFacts(facts, {
  ...options,
  executable: true,
});
console.log({ readable, executable });
```

- `registrationFactsDigest(value)` 先校验闭合 schema，再按 `omni.foundation.registration-facts.v1 || 0x00 || RFC8785(value)` 计算 SHA-256；它不替代 action/workload 绑定校验。
- `validateRegistrationFacts(value, options)` 校验 schema、完整对象摘要和 `expectedManifestDigest`/`expectedWorkloadId` 绑定。manifest 的 `ACCEPTED`、`ACTIVE`、`DISABLED`、`REVOKED` 都是合法可解析线值；默认只读取，不授予执行权。workload 保持 `ACTIVE`、`DISABLED`、`REVOKED` 三态，`ACCEPTED` 不是合法 workload 线值。
- `executable: true` 额外要求 manifest 和 workload 都为 `ACTIVE`。manifest 的 `ACCEPTED`、`DISABLED`、`REVOKED` 与 workload 的非 ACTIVE 状态都抛出 `ContractError("forbidden", ...)`；不把 `DISABLED` 映射成 `REVOKED`，也不把它当成未知枚举。
- 未知或缺失 state、额外字段抛出 `invalid_request`；对象 digest 或两项绑定不匹配抛出 `integrity_error`。校验失败抛错，不返回部分 facts；conformance 的拒绝结果固定为 `canonical_hex=null`、`digest=null`，没有业务写、permit、成功审计或外部发送。

完整可运行示例在构建后执行：

```sh
node examples/registration-facts.mjs
```

示例逐一读取四种 manifest 状态，并实际验证只有 `ACTIVE` 可执行。示例中的显式 revision 只演示线值语法，不规定 `registration_revision` 的首次分配、并发或恢复规则。

## Descriptor JWS 边界

`signWorkloadRegistrationDescriptor` 对六字段 preimage 的 RFC 8785 字节签名。`verifyWorkloadRegistrationDescriptor` 先校验全部 Compact protected header，再通过调用方提供的同步本地 `WorkloadRegistrationTrustView` 查 key 并验完所有签名，最后解析 canonical payload、核对原始 payload digest 和 full Descriptor 的每个字段。`typ` 只要求非空字符串，不另设固定值 allowlist。

`workload_key_thumbprint` 是被注册 workload 密钥的标识，不是 Foundation 注册签名的 `kid`。实现不会用前者查找签名 key，也不会选择 `registration_revision` 的首次值。

依赖要求的 Node 下限为 22。当前包不实现生产 TrustBundle、bootstrap、远程 key URL 或真实注册密钥管理；这些仍是 UNCOVERED。测试私钥和 test-only root 只存在于测试与检查脚本中，不进入生产 tarball。
