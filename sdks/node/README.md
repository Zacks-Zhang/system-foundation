# @foundation/sdk-node

`@foundation/sdk-node` 是 Foundation SDK 的 Node.js 服务端 Runtime 包（FS-01 / T12）。它是 private、未发布的包，只提供进程内配置交叉校验、完整 `BootstrapTrustPin` 的本地校验、`effective_now` 单调锚点时钟、六状态 Runtime、在线材料边界与关闭生命周期。它与 [Python SDK](../python/README.md) 的 T11 Runtime/ports 语义对等，只读复用 [@foundation/sdk-core](../typescript/README.md) 的公开 exports，不把 Node API 泄漏回 sdk-core。

本包不提供真实 Core、IdP、持久数据库、KMS 或 HTTP 客户端的生产默认实现。真实 IdP/Core、生产 KMS、完整正向生产 bootstrap、Collector、完整 L2/L3、部署与 GA 为 **UNCOVERED**。

## 安装与构建

在仓库根目录按以下顺序执行。必须先安装并构建只读的 `@foundation/sdk-core`，因为 `@foundation/sdk-node` 通过 `file:../typescript` 依赖它的 `dist` exports：

```bash
npm ci --prefix sdks/typescript
npm run build --prefix sdks/typescript
npm ci --prefix sdks/node
npm run typecheck --prefix sdks/node
npm test --prefix sdks/node
npm run build --prefix sdks/node
node sdks/node/examples/runtime-bootstrap.mjs
npm pack ./sdks/node --dry-run
```

`sdks/node/package-lock.json` 锁定直接与传递依赖；`npm ci --prefix sdks/node` 无需全局状态。包是 `private: true`，不声明发布目标。

## 公共入口与显式配置

包根导出（`@foundation/sdk-node`）：

- Runtime：`Runtime`、`FoundationSdk`、`RuntimeBootstrapError`、`RuntimeState`、`HealthSnapshot`、`CapabilitySet`、`RuntimeLimits`、`SdkConfig`。
- Trust：`BootstrapTrustPin`、`PIN_FIELDS`、`publicKeyThumbprint`、`verifyBootstrapPin`。
- Clock：`AnchoredClock`、`ReceivedAnchor`、`SystemClock`。
- Bootstrap boundary：`BootstrapRequest`、`VerifiedBootstrap`、`BootstrapAuthority`。
- Ports 与数据契约：`Clock`、`KeyProvider`、`SnapshotStore`、`ReplayStore`、`HttpTransport`、`PortBinding`、`Deadline`、`Cancellation`、`KeyPurpose`、`EndpointPurpose`、`ReplayDisposition`、`Signature`、`KeyMetadata`、`SnapshotWatermark`、`VerifiedMaterialBundle`、`CoreEndpoint`、`HttpRequest`、`HttpLimits`、`HttpStageTimings`、`HttpResponse`。
- Port helpers：`ensureWatermarkNotLower`、`validateReplayArguments`、`consumeReplayOnce`、`validateHttpExchange`、`callHttpTransport`、`signWithKeyProvider`。
- 错误：`ContractError`（来自只读 `@foundation/sdk-core`）。

`SdkConfig` 是显式、fail-closed 的构造输入，必须由调用方提供：`serviceId`、`workloadId`、`manifestBytes`（原始字节）、`manifestSourceVersion`、三个 `coreEndpoints`、`requiredCapabilities`、`requiredKeyPurposes`、`trustDomain`、`rootPin`、`minTrustRevision`、`trustEpoch`、`clock`、`keyProvider`、`snapshotStore`、`replayStore`、`httpTransport`、`bootstrapAuthority`、`httpLimits` 与 `limits`（`RuntimeLimits`）。构造函数不补端口、不回落测试根、自签根、insecure HTTP 或内存 ReplayStore。

`RuntimeLimits` 的 `bootstrapTimeoutMs`、`refreshTimeoutMs`、`refreshIntervalMs`、`maxBootstrapAttempts`、`retryBackoffMs`、`maxManifestBytes`、`maxInFlight`、`maxWaiters` 以及 `HttpLimits` 的全部预算必须是有限正数；非法配置抛出 `ContractError`（通常 `invalid_configuration`）。`SdkConfig.forTestsOnly(...)` 只供 test/conformance 使用，生产构造会用 `productionBacked`、`persistent`、`atomicCompareAndSave`、`persistentCrossInstance`、`atomic` 标志拒绝测试 adapter 与内存 store。SDK 不提供内存 ReplayStore 作为生产默认。

## 完整 BootstrapTrustPin

`BootstrapTrustPin.fromMapping(...)` 必须且只能包含六个字段：`trust_domain`、`root_id`、`min_root_revision`、`root_digest`、`public_key_jwk`、`public_key_thumbprint`。构造时立即校验 Ed25519 OKP public JWK、RFC 7638 thumbprint、canonical id、无符号十进制 revision 与 `sha256:<64 hex>` digest；digest-only、缺 JWK/thumbprint、多余字段或 thumbprint 不一致均 fail-closed。`verifyBootstrapPin(pin, {trustBundle, effectiveNow})` 只读调用 `@foundation/sdk-core` 的完整 snapshot 验签器，校验 TrustBundle、root revision、root digest 与轮换链。

root pin 只来自配置。Runtime 只核对 `BootstrapAuthority` 返回的 pinned root id/digest/thumbprint/revision 与配置完全一致：响应不能自选 root、不能从响应补 key 或热替换 pin。自签根、未知根、fixture 根、trust revision 回退均拒绝。

```js
import { BootstrapTrustPin, FoundationSdk, SdkConfig } from "@foundation/sdk-node";

const pin = BootstrapTrustPin.fromMapping({
  trust_domain: "trust_prod",
  root_id: "root_prod",
  min_root_revision: "3",
  root_digest: "sha256:<64 lowercase hex>",
  public_key_jwk: { kty: "OKP", crv: "Ed25519", x: "<43-char public x>" },
  public_key_thumbprint: "<43-char RFC 7638 thumbprint>",
});

const config = new SdkConfig({ /* 全部必填端口与限额 */ });
const runtime = await FoundationSdk.bootstrap(config);
try {
  const health = runtime.health();
  const capabilities = runtime.capabilities();
} finally {
  await runtime.close(5_000);
}
```

## 六状态与在线启动

公开状态是 `EMPTY`、`BOOTSTRAPPING`、`READY`、`DEGRADED`、`STALE`、`BLOCKED`。`new Runtime(config)` 从 `EMPTY` 开始且不发起 I/O。`FoundationSdk.bootstrap(config)` 只有在完整在线 bootstrap 成功后才返回 `Runtime`；失败抛出带不可执行 `health` 的 `RuntimeBootstrapError`。

`BootstrapAuthority` 是留给 FS-02/FS-03 的窄在线边界，必须访问在线 Core、验证 root pin/轮换、当前 Manifest、完整快照与本次新签 attestation，并回显每次新的 requestId/nonce。Runtime 再核对 response 不选择 root、trust domain、revision/epoch、Manifest digest、required capabilities、时间窗口、水位与 attestation 唯一性。没有注入实现、超时或只有持久材料时不会进入 `READY`；重启后即使 `SnapshotStore` 有文件，也仍必须重新在线 bootstrap，不能复用旧 monotonic anchor 或旧 attestation。

合法转移：

| 当前状态 | 合法后续状态 |
| --- | --- |
| `EMPTY` | `BOOTSTRAPPING`、`EMPTY` |
| `BOOTSTRAPPING` | `READY`、`STALE`、`BLOCKED`、`EMPTY` |
| `READY` | `DEGRADED`、`STALE`、`BLOCKED`、`EMPTY` |
| `DEGRADED` | `READY`、`STALE`、`BLOCKED`、`EMPTY` |
| `STALE` | `BOOTSTRAPPING`、`BLOCKED`、`EMPTY` |
| `BLOCKED` | `BOOTSTRAPPING`、`EMPTY` |

`READY` 是唯一 `readiness === true` 的状态；`DEGRADED` 保留诊断但不 aggregate-ready；`STALE`/`BLOCKED` 清空可执行 capabilities。`health()` 与 `capabilities()` 返回不可变 `HealthSnapshot`/`CapabilitySet`，不启动网络、存储、KMS 或后台刷新。`Runtime.capabilities()` 只发布 SDK 实际实现、Contract 1.0 接受、当前 Manifest required、配置 required 与 Core 返回能力的交集。

## effective_now 与 freshness

每个接收响应在完整字节到达时由 `AnchoredClock.capture()` 建立进程内 `ReceivedAnchor`，只保存 received wall 与 received monotonic。计算严格使用：

```text
monotonic_elapsed = monotonic_now - received_mono
effective_now = max(observed_effective_now, now_wall, received_wall + monotonic_elapsed)
age_ms = max(0, effective_now - issued_at)
```

monotonic 回拨不钳成 0，而是以 `clock_regression` fail-closed；wall 回拨不能续命，wall 前跳会提前失效。每个 anchor 保存已观察的 `effective_now` 高水位；`ensureFresh` 一旦拒绝该 anchor，之后的 wall 回拨与重试仍保持拒绝。Clock 读取遇到 `TimeoutError` 归一化为 `timeout`，其它异常归一化为 `unavailable`，错误消息不泄漏 adapter 原文。`age_ms >= max_stale_ms` 与 `effective_now >= valid_until` 的等号边界均拒绝；anchor 属于当前进程对象，`clear()`、`discard()` 或新进程不能复用。

## Ports 与截止时间

| Port | 约束 |
| --- | --- |
| `Clock` | `wallTime(): Date`、`monotonic(): number \| bigint`；时间不能来自请求或响应 |
| `KeyProvider` | `sign(keyRef, payload, purpose, {deadline, cancellation})` / `publicMetadata(keyRef, {deadline, cancellation})`；只接受受限 `KeyPurpose`，purpose 隔离，不能签发 token/root |
| `SnapshotStore` | `load({deadline, cancellation})` 与原子 `compareAndSave(expectedWatermark, bundle, {...})`；拒绝更低水位/head/epoch/digest，只接收 Runtime 已验签构造的 bundle |
| `ReplayStore` | `consume(namespace, key, bindingDigest, ttlMs, {...})` 返回 `ReplayDisposition.NEW/REPLAY/CONFLICT`；生产必须持久、跨实例、原子。`consumeReplayOnce` 只放行 `NEW`；`REPLAY`、`CONFLICT`、未知结果与 store 不可用 fail-closed |
| `HttpTransport` | `send(request, limits, {deadline, cancellation})` 支持 pool/connect/write/read/total 预算与请求/响应大小上限；SDK 不自动鉴权或重试。`callHttpTransport` 验证 timing、总 deadline、响应上限与取消 |
| `BootstrapAuthority` | FS-02/FS-03 在线 bootstrap/refresh 验证边界；无内置成功 fallback |

所有异步 port 都显式接收 `Deadline` 与 `Cancellation`。`Deadline.fromTimeoutMs(...)` 用原始纳秒计算；`Cancellation` 的取消向 port 传播。`PortBinding(trustDomain, serviceId, workloadId)` 必须与配置一致。`ensureWatermarkNotLower` 拒绝水位回退与同水位不同 digest。

## bootstrap、刷新、取消与 close

`FoundationSdk.bootstrap`、`Runtime.bootstrap` 与 `Runtime.refreshNow` 都是 async。bootstrap 对瞬时 `timeout`/`unavailable`/`snapshot_stale`/`cancelled` 做有界重试，每次重试生成新 requestId/nonce；安全绑定、root pin、trust domain/revision/epoch、Manifest digest、签名结构、水位或持久状态错误立即 `BLOCKED`。在线刷新使用 singleflight；可证明更旧的 `revision_conflict` 候选只在当前材料仍新鲜有效时隔离为 `DEGRADED`；其他安全失败 `BLOCKED` 并清空 capabilities。旧 generation 的异步结果不能覆盖新状态。发布 `READY` 前在同一 Runtime 锁内对同一 anchor 再验一次 freshness。

`await runtime.close(graceMs, {cancellation?})` 幂等：先禁止新工作，再传播取消到 bootstrap、refresh、timer、等待者与传输/KMS，grace 到期后强制取消并以固定上界等待任务收敛；仍不收敛时以 `close_timeout` 失败并保持诚实状态。全部收敛后 Runtime 为 `EMPTY`、capabilities 为空，不能再 bootstrap 或执行授权；需要重新接入时创建新 Runtime。

## 离线示例与 UNCOVERED

```bash
node sdks/node/examples/runtime-bootstrap.mjs
```

示例不注入假 Core 成功、不携带私钥或 Secret；它演示六字段 pin 的本地拒绝、wall 回拨不续命、monotonic 回拨 fail-closed 与等号边界。真实 IdP/Keycloak、Core、完整正向生产 bootstrap/readiness、FS-02/FS-03 材料与策略验证、真实 KMS/HSM、持久跨实例 ReplayStore、HTTP 重试/幂等集成、本地 PEP、L2/L3、生产部署和 SDK GA 均为 **UNCOVERED**。
