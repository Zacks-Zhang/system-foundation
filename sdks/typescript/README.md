# @foundation/sdk-core

FC-03C 的 Node.js Foundation 契约消费包。线类型、closed schema 常量和契约元数据均由 `catalog.json` 及其 catalog 指定的三份 JSON Schema 生成；不维护第二套手写字段模型。包内提供 RFC 8785、Descriptor digest、Ed25519 Compact JWS 签名与验签，以及 full Descriptor 的六字段绑定校验。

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

测试逐一执行 catalog 指定的五份向量，共 145 条，其中 Descriptor JWS 为 75 条。`dist/conformance.js` 是本地 probe：

```sh
node dist/conformance.js \
  --catalog ../../contract/generated/catalog.json \
  --vector ../../contract/generated/vectors/workload-registration-jws.json
```

TypeScript 使用 NodeNext ESM 和 `tsc`，构建输出 `dist`，包含声明文件且不包含 source map。npm 生产 tarball 不包含 probe、test-only trust 适配器、生成器、测试、向量、fixture 或上游 contract 文件，也不暴露 conformance bin 或 export。`scripts/check-package.mjs` 使用真实 tarball 在空目录安装，并从外部输入测试私钥和本地 trust view 实际执行签名与验签。

## Descriptor JWS 边界

`signWorkloadRegistrationDescriptor` 对六字段 preimage 的 RFC 8785 字节签名。`verifyWorkloadRegistrationDescriptor` 先校验全部 Compact protected header，再通过调用方提供的同步本地 `WorkloadRegistrationTrustView` 查 key 并验完所有签名，最后解析 canonical payload、核对原始 payload digest 和 full Descriptor 的每个字段。`typ` 只要求非空字符串，不另设固定值 allowlist。

`workload_key_thumbprint` 是被注册 workload 密钥的标识，不是 Foundation 注册签名的 `kid`。实现不会用前者查找签名 key，也不会选择 `registration_revision` 的首次值。

依赖要求的 Node 下限为 22。当前包不实现生产 TrustBundle、bootstrap、远程 key URL 或真实注册密钥管理；这些仍是 UNCOVERED。测试私钥和 test-only root 只存在于测试与检查脚本中，不进入生产 tarball。
