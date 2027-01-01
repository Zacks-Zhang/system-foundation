# @foundation/sdk-node

`@foundation/sdk-node` 是 Foundation SDK 的 Node.js 服务端 Runtime 包（FS-01 / T12）与进程内 FS-02 身份/上下文 API（T14）。它是 private、未发布的包，提供进程内配置交叉校验、完整 `BootstrapTrustPin` 的本地校验、`effective_now` 单调锚点时钟、六状态 Runtime、在线材料边界与关闭生命周期，以及 `IdentityVerifier`、`TrustBundleMaterial`、`ContextFactory` 与异步持久 `ReplayGuard`（见下文 FS-02 章节）。它与 [Python SDK](../python/README.md) 的 T11 Runtime/ports 语义对等，只读复用 [@foundation/sdk-core](../typescript/README.md) 的公开 exports，不把 Node API 泄漏回 sdk-core。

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

示例不注入假 Core 成功、不携带私钥或 Secret；它演示六字段 pin 的本地拒绝、wall 回拨不续命、monotonic 回拨 fail-closed 与等号边界。真实 IdP/Keycloak、Core、完整正向生产 bootstrap/readiness、FS-03 材料与策略验证、FS-02 的真实 Keycloak/Core 联合验收、真实 KMS/HSM、生产持久跨实例 ReplayStore、HTTP 重试/幂等集成、本地 PEP、L2/L3、生产部署和 SDK GA 均为 **UNCOVERED**。

## FS-02 Identity、Context 与 ReplayGuard（T14）

`@foundation/sdk-node` 现提供与 Python T13 对等的进程内 FS-02 公共 API：`IdentityVerifier`、`TrustBundleMaterial`、`ContextFactory` 与异步持久 `ReplayGuard`，以及对应类型 `OidcTrustConfig`、`OidcCredential`、`OidcTokenVerifier`、`OidcIdentityExpectation`、`ActorAssertionCredential`、`ActorAssertionExpectation`、`IdentityMappingSource`、`VerifiedIdentity`、`JwksFetcher`、`VerifiedContextMaterial`、`VerifiedMaterialSource`、`SigningKeyBinding`、`ContextVerifyExpectation`、`ReplayReceipt` 等。它只读复用 `@foundation/sdk-core` 的公开 exports（闭合 schema 校验、Ed25519/RFC 8785 摘要、`verifyActorAssertion`、`verifyContextEnvelope`、`attenuateAuthorizationScope`、`validateTrustBundle` 等）以及 sdk-core 的加性语言中立导出 `prepareContextEnvelopeSigning`/`parseJson`（见 [sdk-core README](../typescript/README.md)）；Node API、密钥、存储或 HTTP 不进入 sdk-core，不新增任何依赖、锁文件、公开 HTTP/OpenAPI/Wire 字段或错误码枚举。真实 Keycloak/Core 联合运行、生产 KMS/HSM/TLS、生产 ReplayStore 实现仍为 **UNCOVERED**。

### IdentityVerifier

```js
const verifier = new IdentityVerifier({ oidcTrust: [oidcConfig], jwksFetcher });
const identity = await verifier.verify(credential, expectation, { deadline, cancellation });
```

- `new IdentityVerifier({ oidcTrust?, jwksFetcher? })`：`oidcTrust` 为空时只接受 ActorAssertion 凭证（OIDC 路径返回 `invalid_request`，R3）。配置非法、重复 issuer、缺 `jwksFetcher`或未知成员抛 `invalid_configuration`。
- 凭证是闭类型：`OidcCredential.fromString(compactJwt)` 或 `ActorAssertionCredential.fromObject(actorAssertion)`；二者都是不透明包装，`toString`/inspect 不回显原文，普通字符串/对象被拒绝（`invalid_request`）。
- **OIDC 路径**（`credential` 为 `OidcCredential`，`expectation` 为 `OidcIdentityExpectation`）：
  - `OidcTrustConfig` 在构造时 fail-closed：`issuer` 必须是不带尾斜杠、无 userinfo/query/fragment 的绝对 `http(s)` URI 且含规范路径；`jwksUrl` 必填且与 issuer 同源（本切片无动态 discovery）；`allowedAudiences` 1..64 唯一；`allowedClientIds` 可空或 1..256 唯一 canonical id；`allowedAlgorithms` 固定 `["RS256"]`；非 loopback 必须 HTTPS，loopback HTTP 仅在显式 `forTestsOnly: true` 时允许。限额默认与上下界对齐 Core T07 `OidcConfig`：`timeoutSeconds` 0.5..30（5），`cacheTtlSeconds` 1..3600（300），`refreshCooldownSeconds` 1..60（5），`maxUnknownKidRefreshes` 1..5（3），`refreshWindowSeconds` 1..3600（60），`maxClockSkewSeconds` 0..120（30），`maxTokenBytes` 256..65536（16384），`maxJwksBytes` 1024..4194304（1048576），`maxKeys` 1..512（128）。
  - `OidcIdentityExpectation` 承载受信路由事实：`issuer`、`audience`、`tenantId`、`expectedActorKind`（`CALLER_ONLY`/`END_USER`）、`effectiveNow`、`mappingSource` 与可选 `sourceRequestId`；不接受任何 tenant/caller/user/session/delegation/role hint，未知成员直接 `invalid_request`。期望 `issuer` 不在 verifier 配置白名单 → `invalid_request`（R3）；`audience` 不在该 issuer 白名单 → `unauthenticated`。
  - 严格 token 校验复用 T07 语义：严格 base64url 与严格 JSON（BOM/重复键/非法 UTF-8/非有限/越界整数拒绝）；header 仅允许 `alg/kid/typ`（拒绝 `jku/x5u/jwk/crit/b64`），`alg=RS256`，`typ` 若存在必须 `JWT`；claims 要求 `iss == configured issuer`、`sub`、`typ == Bearer`、`azp` canonical 且受白名单约束、`client_id/clientId` 一致、`aud` 为 string 或非空唯一 string[] 且含期望 audience、`iat/nbf/exp` 有限正 NumericDate 且满足时钟偏差/前后序/未过期。token 超过 `maxTokenBytes` → `limit_exceeded`（R2）；其他凭证/编码/JSON/字段形状失败 → `invalid_request`；token `iss` 不符、签名错误、过期/未生效、错 `aud/typ/azp`、未知 kid → `unauthenticated`。token 中的 `groups`/`realm_access` 等角色/组 claim 永不进入主体、证据或错误，hint 不提权。
  - JWKS 仅由注入的 `JwksFetcher.fetch(jwksUrl, { timeoutMs, maxJwksBytes, maxKeys }, { deadline, cancellation }) -> Promise<JwksHttpResponse{status, contentType, body, finalUrl}>` 提供；SDK 校验 HTTP 200（否则 `unavailable`）、同 URL 且拒绝重定向（否则 `integrity_error`）、JSON content-type、实际 body 与 key 数上限（`limit_exceeded`）、拒绝私有 JWK 字段/非 RSA/`use`/`alg` 越界/未知字段/弱 RSA（<2048 bit）/偶或小 `e`/重复 `kid`（`integrity_error`）。每个 issuer 独立缓存公钥与提取时刻（不缓存决定）；未知 kid 只做一次有界 singleflight 刷新，受 `refreshCooldownSeconds`、`maxUnknownKidRefreshes`/`refreshWindowSeconds` 预算和时钟回退（`clock_regression`）约束；冷却、预算分别映射到 `unauthenticated`/`rate_limited`。`JwksFetcher` 实现负责在读取 body 前执行 `Content-Length`/大小上限与 TLS；生产 HTTP/TLS 适配器保持 UNCOVERED。
  - 验签后只把已验证事实（`issuer`、`clientId`、`audiences`、`issuedAt`/`notBefore`/`expiresAt`、`subjectDigest` = `externalSubjectDigest({issuer, subject})`、`keyThumbprint` = RFC 7638 RSA thumbprint）交给注入的 `IdentityMappingSource.resolveMapping(verifiedExternal, expectation, { deadline, cancellation })`；原始 token/subject 不离开验证栈。SDK 重算 `principalContextDigest` 并要求等于 mapping 的 `principalDigest`，要求 `principal.actor_kind == expectedActorKind`、`tenant_id == expectation.tenantId`、`identityRevision`/`identityEpoch` 为 canonical uint64；结构/digest/actor kind/tenant/revision 不一致 → `integrity_error`；mapping 抛出的 `forbidden`/`unavailable`/`timeout`/`cancelled` 原样传播，其他异常归一化为 `unavailable`/`timeout`。`orgUnits` 不进入 `VerifiedIdentity` 或 Envelope。
- **ActorAssertion 路径**（`credential` 为 `ActorAssertionCredential`，`expectation` 为 `ActorAssertionExpectation{ expectedIssuer, expectedAudiences, effectiveNow, trustMaterial, sourceRequestId? }`）：复用 sdk-core `verifyActorAssertion` 完成闭合 schema、单签名、canonical payload、Digest/reference/ExecutionProjection 与 `validateActorContext`；FS-02 先经 `TrustBundleMaterial` 校验 `IssuerTrust`（`ACTOR_ASSERTION` 用途、`ACTIVE`、窗口、`expectedAudiences` 子集）、实际签名 key 的 issuer/用途/状态/root，再在验签后要求 `principal.actor_kind ∈ allowed_actor_kinds` 并以 `verifyAssertionReference` 复核 reference 的 issuer/key thumbprint/usage/actor kind；`CALLER_ONLY` ActorAssertion 仍由 S03 拒绝。原语返回的 `integrity_error`/`invalid_request` 保持不重包装；未知/禁用/错用途/错 issuer/错 actor kind/窗口或状态失效一律 `unauthenticated`。
- **`VerifiedIdentity`** 是 provenance 密封对象（仅 `IdentityVerifier.verify` 可创建，`new VerifiedIdentity(..., Symbol())`、`Object.create` 原型副本或普通对象均不可用且不被 `ContextFactory` 接受）。字段：`principal`/`principalDigest`、`identityRevision`/`identityEpoch`、`actorKind`、`method`（OIDC 路径按 `expectedActorKind` 派生 `OIDC_USER`/`OAUTH_CLIENT`；ActorAssertion 路径取自 `verification_evidence.method`）、`issuer`/`externalSubjectDigest`、`verifiedKid`/`keyThumbprint`、`expiresAt`、`execution`/`actorContext`/`assertionReference`/`assertionDigest`/`executionContextDigest`（OIDC 路径均为 `null`；ActorAssertion 路径完整自洽）与 `verificationEvidence` 安全投影（不含原始凭证）。返回对象及嵌套对象全部深度冻结，不保留原始 token、assertion 原文或私钥。

### TrustBundleMaterial 与只读 trust view

`new TrustBundleMaterial(trustBundle, { effectiveNow })` 只消费调用方提供的已验证 TrustBundle；构造与每次视图调用都重新执行冻结的 `validateTrustBundle`（schema、content digest、Ed25519 content 签名、root/rotation、bundle/root/key 窗口与 `max_stale_ms`；窗口/陈旧/未来签发保持 `snapshot_stale`，结构/摘要/合并篡改保持 `integrity_error`/`unauthenticated`），不重写任何摘要或签名算法、无 I/O、无缓存。

- `getActorAssertionKey(kid, { issuer, effectiveNow })`：`IssuerTrust(issuer)` 必须存在、`ACTIVE`、窗口内且 `allowed_usages` 含 `ACTOR_ASSERTION`；key 必须 `issuer` 匹配、`usages` 含 `ACTOR`、`state ∈ {ACTIVE, RETIRING}`、窗口有效且 `root_id` 指向 `ACTIVE` 且窗口内的 root。未知 kid/issuer、越窗、禁用/撤销、错用途均 `unauthenticated`。
- `contextEnvelopeTrustView(expectedAudience)` 返回 `ContextEnvelopeTrustView`：额外要求 `IssuerTrust` `WORKLOAD_ENVELOPE` 用途且 `expectedAudience ∈ audiences`，key `usages` 含 `WORKLOAD`、状态/窗口/root 有效。
- `validateActorAssertionExpectation(...)`、`ensureActorKindAllowed(...)`、`verifyAssertionReference(reference, { actorKind, effectiveNow })` 与 `assertSigningKey({ kid, issuer, workloadId, expectedAudience, thumbprint, effectiveNow })` 供 `IdentityVerifier` 与 `ContextFactory` 共享同一只读视图。本切片不实现 TrustBundle 获取/刷新或生产 root 链。

### ContextFactory

`new ContextFactory({ config, signingKey, materialSource })`：`config` 必须是 FS-01 `SdkConfig`，且 `requiredKeyPurposes` 与 `keyProvider.purposes` 都包含 `KeyPurpose.CONTEXT_ENVELOPE`；`signingKey` 为 `SigningKeyBinding{ keyRef, kid, issuer, workloadId, thumbprint }`（`workloadId` 必须等于 `config.workloadId`）；`materialSource` 为同步无 I/O 的 `VerifiedMaterialSource.currentMaterial() -> VerifiedContextMaterial`（FS-03 提供真实快照读取；本切片测试注入真实形状 fixture）。构造不合法抛 `invalid_configuration`。

`VerifiedContextMaterial` 持有闭合 `trustBundle`、`effectiveAction`（构造时以 `effectiveActionDigest` 校验自摘要）、`resourceDescriptor`、`declaredFields`、`policyRevision`/`trustRevision`（canonical uint64）与可选 `expectedResourceInstanceDigest`。`requireActivation`/`workloadActive` 属 FS-03，不在本切片实现（UNCOVERED）。

- `await create(identity, execution, scope, binding, { audience, ttl, traceparent, notAfter?, extensions?, deadline, cancellation }) -> compact JWS`：只接受 provenance 密封的 `VerifiedIdentity`；`execution` 通过 `validateActorContext`，并要求 `principal`/`principal_digest`/`actor_kind` 与 identity 一致、`execution.assertion_reference` 与 identity 一致；`CALLER_ONLY` 必须 session/delegation/assertion reference 全 null 且 `assertion_digest == null`，`END_USER` 必须 `session.state == ACTIVE` 且 assertion reference 非 null（D2；违反为 `integrity_error`/`forbidden`）。`scope` 以当前 material 走 `validateAuthorizationScope` 且 `parent_scope_digest == null`；`binding` 是闭合 `RequestBinding`，`operation_digest` 与 scope 不符为 `context_mismatch`。`audience` 为 URI 或非空唯一 URI 数组且必须全部在 `IssuerTrust` 允许集合；`ttl` 为 1..120 秒整数，`iat/nbf/exp` 取 `Clock.wallTime()` UTC 秒且 `exp <= identity.expiresAt`；`not_after` 缺省取 `scope.not_after`，必须满足 `scope.not_after <= not_after <= exp`；`traceparent` 必须是规范 W3C v00；`jti` 每次调用由 CSPRNG 生成 `jti_<32 hex>`；`hop=0`、`parent_envelope_digest=null`、`fence_epoch=null`；`extensions` 缺省 `{}`，经闭合 schema 与凭证扫描。签发前以 `keyProvider.publicMetadata(keyRef)` 校验闭合 Ed25519 JWK/thumbprint/purpose/一致性（`integrity_error`/`forbidden`/`unavailable`/`timeout`），并用 `TrustBundleMaterial.assertSigningKey` 按每个 audience 复核签名 key；随后 `prepareContextEnvelopeSigning` 校验闭合 Envelope 并由 `signWithKeyProvider` 只签 `KeyPurpose.CONTEXT_ENVELOPE`。payload/日志/异常/返回对象不含私钥或原始凭证。
- `verify(envelope, expectation) -> VerifiedContext`（同步、纯本地 `[no-io]`）：`ContextVerifyExpectation{ material, expectedIssuer, expectedWorkloadId, expectedAudience, effectiveNow, parentContext?, enforceTime? }`。每次调用按 `effectiveNow` 重建 `TrustBundleMaterial` 与只读 trust view，再走冻结的 `verifyContextEnvelope`（schema、Ed25519 签名、issuer/workload/audience/时间窗、hop/parent/continuation、scope/ResourceFacts/RequestBinding、`scope_digest` 额外字段拒绝与凭证扫描），最后追加 FS-02 不变量：`CALLER_ONLY` 不得携带 session/delegation/assertion reference/digest（`integrity_error`），`END_USER` 必须带完整 assertion reference（`integrity_error`）且按 4.3 复核 reference（`unauthenticated`）。未知 kid/issuer、错用途、`jku/x5u` 或未知 `crit` 均 fail-closed；不读 hint、不刷新 JWKS/TrustBundle、不访问任何 port 或网络（测试用 throwing port/clock/fetch 证明零调用）。
- `await attenuate(context, reduction, binding, { audience, ttl, traceparent, notAfter?, extensions?, deadline, cancellation }) -> compact JWS`：只接受 provenance 密封的 `VerifiedContext`（伪造父对象在签名后的 continuation 复核中 `invalid_request`）；`reduction` 只能含子 `authorizationScope`（`parent_scope_digest` 必须等于父 scope 摘要）。只允许符合 Wire §8.3 的机械缩权：action/resource type/selector/operation/payload/ResourceFacts 摘要全等，`COLLECTION↔INSTANCE` 与实例替换拒绝；DataScope 必须与父规范相等或为规范 `AND[parent, extra]`（§5.1.2；`expressionAttenuates`/`dataScopeAttenuates` 复用，未规范化排序、重复、`OR` 包裹、否定父级或扩大均 `invalid_request`，且在任何 `KeyProvider.sign` 之前拒绝）；field projection 仅子集；freshness 不降级、approval 不取消、deadline 只缩短、audience 为非空子集、`exp` 不晚于父 `exp`、`not_after` 不晚于父 `not_after` 且不早于子 scope；`hop = parent.hop + 1 <= 32`；`parent_envelope_digest` 为父 JWS 实际字节摘要；新 `jti` 不复用父 `jti`；子 actor 保持父 principal/session/delegation（`remaining_depth` 只减不增）/assertion reference/`identity_epoch` 与不回退的 `identity_revision`；`extensions` 只能原样保留父级既有键（新增/改写 `forbidden`）；父已过期（`effectiveNow >= parent.expiresAt`）为 `unauthenticated`，`>= parent.not_after` 为 `forbidden`。签名后立即以 `parentContext` 调用同一 `verify` 通过冻结 continuation 校验后才返回 Envelope。

### ReplayGuard

```js
const guard = new ReplayGuard(store, { binding, clock });
const receipt = await guard.consume(verifiedContext, requestBinding, { effectiveNow, deadline, cancellation });
```

- `store` 为 FS-01 注入式 `ReplayStore`（`binding`、`persistentCrossInstance`、`atomic` 由生产 `SdkConfig` 校验；SDK 不提供内存默认，测试 adapter 必须显式标注 test-only）；`store.binding` 必须等于 `binding` 否则 `invalid_request`，配置缺项 `invalid_configuration`。
- `consume` 只接受 provenance 密封的 `VerifiedContext`（普通 dict、`{...ctx}` 副本拒绝为 `invalid_request`）；`binding` 必须是闭合 `RequestBinding` 且 `requestBindingDigest(binding) == context.requestBindingDigest`，否则 `context_mismatch`。PUBLIC 豁免只能由已验证事实共同派生（`scope.effective_freshness_class == PUBLIC_NONSECURITY`、`effective_action.effective_category == PUBLIC_NONSECURITY`、`scope.action == effective_action.action`、`scope.resource.resource_type == effective_action.resource_type`、`principal.actor_kind == CALLER_ONLY` 且 session/delegation/assertion reference 全 null）；满足则返回 `null` 且不调用 store；其余情况（含全部 `LOCAL_READ`）一律消费，调用方没有任何豁免开关或额外选项。
- 时间检查使用传入 `effectiveNow`：`>= expires_at` → `unauthenticated`，`>= not_after` → `forbidden`，早于 `nbf` → `unauthenticated`。持久消费经 FS-01 `consumeReplayOnce`：固定 namespace `context_envelope_jti`，owner key 为跨语言一致的内部编码 `omni.foundation.replay-owner.v1:` + base64url(SHA-256(`"omni.foundation.replay-owner.v1" || 0x00 || JCS([iss, aud, jti])`))（D7；不是 Wire 摘要域，≤512 且无 NUL），`aud` 取当前接收单值 `context.audience`，`bindingDigest = context.requestBindingDigest`，`ttl = (expires_at - effectiveNow) + 120s`。`NEW` 返回不可变 `ReplayReceipt`（Wire 字段：`iss`、`aud`、`jti`、`request_binding_digest`、`first_consumed_at`、`expires_at`、`retain_until = expires_at + 120s`）；`REPLAY → replay_detected`、`CONFLICT → replay_conflict`、未知 disposition → `integrity_error`、store 不可用/超时/取消/时钟回退 → `unavailable`/`timeout`/`cancelled`/`clock_regression`，一律 fail-closed，不回落内存。

### 错误分类（与 Python T13 共享断言表）

| 情形 | `error_code` |
| --- | --- |
| `OidcTrustConfig`/verifier/`ContextFactory`/`ReplayGuard` 配置非法、缺 mapping source 或依赖 | `invalid_configuration` |
| 凭证/Envelope/参数形状、非 canonical base64url、严格 JSON 失败、未知/缺失字段、重复键、非法时间格式、数值溢出、期望 issuer 未配置（R3） | `invalid_request` |
| token `iss`/签名/`aud`/`typ`/`azp`/时间窗/未知 kid、issuer trust 或 key 不在授权用途、actor kind/audience 不允许、assertion reference 在 TrustBundle 找不到 | `unauthenticated` |
| TrustBundle 窗口/`max_stale_ms`/未来签发（冻结 `validateTrustBundle` 原值） | `snapshot_stale` 等原值 |
| token（R2）或 JWKS 响应/声明长度超过 `max_token_bytes`/`max_jwks_bytes`/`max_keys` | `limit_exceeded` |
| JWKS 重定向/畸 JSON/结构非法/私有字段/弱 RSA/重复 kid；mapping digest/actor_kind/tenant/revision 不符；`CALLER_ONLY` 带 reference/digest、`END_USER` 缺 reference；KeyProvider 返回不匹配 | `integrity_error` |
| JWKS 非 200/网络失败；mapping/store/port 不可用 | `unavailable` |
| 端口超时/超时换算；deadline 到期 | `timeout` |
| 取消（端口或调用方） | `cancelled` |
| mapping 缺失/禁用；audience 扩大、非活动 session、`not_after` 已到、key purpose 未授权、approval 取消/扩权、extensions 新增/改写 | `forbidden` |
| 未知/不可达/预算耗尽的 JWKS 刷新冷却/窗口 | `rate_limited` |
| 时钟回退（JWKS 缓存/端口调用） | `clock_regression` |
| RequestBinding/operation/identity_revision/ResourceFacts 与已验证上下文不一致 | `context_mismatch` |
| Envelope issue/sub/audience/时间窗/签名或 scope/action/resource 不一致、attenuation 扩大 | 冻结 `verifyContextEnvelope`/`validateAuthorizationScope`/`validateActorContext` 原值（`unauthenticated`/`invalid_request`/`integrity_error`/`forbidden`/`context_mismatch` 等） |
| Replay 重复 jti / 同 jti 异 binding / binding 与上下文不符 | `replay_detected` / `replay_conflict` / `context_mismatch` |

### 示例、fixtures 与验证

`sdks/node/examples/fs02-identity-context.mjs` 是离线可执行示例（真实 Ed25519 ActorAssertion 与 RS256 JWKS/JWT 验签、create/verify/attenuate、ReplayGuard 正负例与 widening 拒绝；输出仅 digest/kid/错误码与 UNCOVERED 行，不含 token/assertion 签名/私钥）：

```bash
npm ci --prefix sdks/typescript
npm run build --prefix sdks/typescript
npm ci --prefix sdks/node
npm run typecheck --prefix sdks/node
npm test --prefix sdks/node
npm run build --prefix sdks/node
node sdks/node/examples/runtime-bootstrap.mjs
node sdks/node/examples/fs02-identity-context.mjs
npm pack ./sdks/node --dry-run
```

测试（`test/runtime/jwks.test.mjs`、`trust-material.test.mjs`、`identity-verifier.test.mjs`、`context-factory.test.mjs`、`replay-guard.test.mjs`、`fs02-public-api.test.mjs`，配套 `test/fs02-support.mjs`）仅使用真实密码学材料与 `test/fixtures/fs02/*.json`（`test_only`、无私钥）：`core-fixtures.json` 含 Core T07/T09 形状闭合 PrincipalContext、`identity_revision`/`identity_epoch`、真实 Ed25519 签名 TrustBundle、六字段 BootstrapTrustPin 与真实签名 ActorAssertion；`oidc-rs256-fixture.json` 含 Keycloak 形状 RSA-2048 公钥 JWKS 与真实 RS256 签名 JWT（含 `groups`/`realm_access` 证明角色 claim 不进入主体）。运行期用真实 `node:crypto` 生成 Ed25519/RSA 密钥签名 ActorAssertion、TrustBundle、JWT 与 Envelope；使用真实 loopback HTTP JWKS 服务端、任务临时目录中的原子文件 `FileReplayStore`（跨实例/重启/跨进程共享，`production_backed=false`、test-only）与故障注入 store/clock/fetcher/KeyProvider。覆盖矩阵：OIDC/JWKS 配置与严格解析正负、传输/限额/重定向/超时/取消、缓存 TTL/冷却/窗口预算/singleflight/时钟回退、TrustBundle 窗口/用途/state/root/篡改、ActorAssertion 正负与 S03 原语错误码、mapping 边界与失败分类、create/verify/attenuate 正负与 continuation/机械缩权/§5.1.2 DataScope 衰减、ReplayGuard 全类别消费/PUBLIC 派生/冲突/故障与跨进程持久 store、冻结 `context.envelope.*` 向量回归与跨语言钉死摘要/错误码表。无 skip、无 fake IdP/数据库/固定假字符串、无私钥落库。

Conformance：sdk-core 的加性导出在 `conformance/isolation.py` 的 `NODE_EXPORTS` 中精确追加 `prepareContextEnvelopeSigning` 与 `parseJson`（未删除/改名既有条目、未使用通配、未改其它 conformance 逻辑）；`bash conformance/check-isolation.sh --policy-stage S05-06` 与 `pytest conformance/tests/test_isolation.py` 须通过。真实 Keycloak 26.8.4/PostgreSQL 17.12/Core 联合运行由 T15 验收。

### UNCOVERED（FS-02 切片边界）

- 真实 Keycloak/Core/PostgreSQL 联合运行（T15）、真实 IdP discovery/轮换、跨实例 session/撤销联动、生产 `IdentityMappingSource`/IdentitySnapshot（T10/FS-03）。
- LocalPep/Policy/DataScope 求值/Decision/PolicyBundle/PolicyAttestation/FenceAttestation/RegistrationFacts/Grant/ExecutionPermit/Approval/Async worker 重检（FS-03/FS-04/FS-06）——`VerifiedContextMaterial`/mapping/trust 只是留给 FS-03 的窄边界。
- HTTP/MCP/WebSocket 传输适配器（FS-06）、BFF/Web（T10/FS-09）、公开 HTTP 管理面/OpenAPI/TLS 网络契约。
- 生产 KMS/HSM、远程签名审计/销毁、KeyProvider/JwksFetcher/ReplayStore 的 SDK 生产实现、生产持久跨实例业务 ReplayStore（FS-07/业务）、HA/PITR/备份/完整正向 bootstrap/readiness/部署/Collector/SDK GA。
- 其他 IdP/JWT 算法（本切片固定 RS256，与 T07 一致）、运行时 discovery（仅显式固定同源 `jwks_url`）、加载远程证书链、跨受众 multi-tenant workload mapping、旧根泄露后的 `identity_epoch` 系统级联动。

## FS-03 Policy 材料接受与 LocalPep

`@foundation/sdk-node` 新增与 Python 对等的公共 API：`PolicyMaterialConfig`、`PolicyMaterialLimits`、`PolicyRecoveryCheckpoint`、`VerifiedPolicySnapshot`、`PolicySnapshotAuthority`、`PolicyRefresher`、`RefreshReport`、`RuntimePolicyMaterialSource`、`LocalPep`、`Decision`（以及常量与 `PolicySnapshotSource` 类型）。`Runtime` 仅加性新增 `material` getter、`effectiveNow()` 与 `refreshNow(reason?)`。

- `PolicySnapshotAuthority` 实现 FS-01 `BootstrapAuthority`：通过注入的 Wire 类型 `PolicySnapshotSource` 验证 `BootstrapResponse`、六字段 `BootstrapTrustPin`/root 轮换链、完整 `SnapshotContent`、`PolicyAttestation`/`SnapshotHead` 与 SDK-local `PolicyRecoveryCheckpoint`；每次刷新构造闭合 `AttestationRequest`（新 `request_id`/随机 nonce/`known_content_digest`）并核对响应回显与 `request_digest`。bootstrap 响应中的 `policy_attestation` 仅做结构/签名/头/content 绑定且不得据此 READY（D-FS03-05）。`VerifiedPolicySnapshot.resourceAttributeTypeMap()` 从 bundle 引用的已签名 `ResourceDescriptor` 派生 bundle 级 `resource_attribute_type_map`（同名属性类型冲突以 `integrity_error` fail-closed）；接受期按 T17/计划 §5.2 步骤 6 使用 sdk-core `validateLocalPepBundleBindings` 做与 Python `_validate_decision_bundle` 同等的类型绑定表达式校验（保留 per-(rule, action) 已声明属性校验），`LocalPep` 求值使用同一 bundle 级映射。空创世 `RevocationPage`（`entries=[]`，wire §6.5 合法）的检查点保留位置 cursor，但映射到冻结 `loadSnapshot` 八字段水位时 `highest_revocation_cursor`/`highest_revocation_digest` 成对为 null，刷新与重启保持一致。
- `LocalPep.authorize(context, invocation, freshFacts?)` / `authorizeApprovalRequest(context, approvalOperation, invocation, freshFacts?)` 为同步无 I/O 管线：第一步 `validateActionInvocation` 对 sealed scope 比较并绑定当前签名 `EffectiveActionDescriptor`/`ResourceDescriptor`（action/resource_type 相等、sealed scope `action`/`resource.resource_type` 与当前 descriptor 一致、类别不降级、`CRITICAL_APPROVAL` 需 `approval_required`、field projection 与当前 ResourceDescriptor 已声明字段、ResourceFacts 摘要；策略刷新后的旧 context 按当前 descriptor 抛 `ContractError` 而非返回 `Decision`）→ context 当前性与身份/OrgUnit/Registration 状态及 `effective_now` 时间窗（context 过期与 scope `not_after`）→ 签名 `effective_category`（FRESH/CRITICAL fail-closed）、300/60 秒与 `valid_until`/scope deadline/future skew 边界、复用 sdk-core `evaluateLocalPepDecision` 求值（DENY 优先、DataScope/field projection、baseline 扩权 `forbidden`、预算 `runtime_evaluation_error`）。返回不可变 `Decision`（`toMapping()` 输出 snake_case 投影与 `materials`/`constraints`；`grantBinding`/`permitBinding` 恒为 `null`）。结构合法拒绝返回 `DENY` + 稳定 `reasonCode`；篡改/完整性/过期/scope 不符/扩权/未知 feature 抛 `ContractError`。
- `authorizeApprovalRequest` 通过冻结 `approval_request_scope_derive` 派生申请 scope 并以该派生 scope 为比较基准；`freshFacts` 非 null 一律 fail-closed（FS-04 未实现，UNCOVERED）。
- 示例：`node sdks/node/examples/fs03-policy-pep.mjs`（离线、临时测试密钥、显式 UNCOVERED 标记）；共享向量见 `conformance/local_pep/`（`bash conformance/run-local-pep.sh`）。测试：`npm test --prefix sdks/node`（含 `test/runtime/policy-materials.test.mjs`、`local-pep.test.mjs`、`fs03-public-api.test.mjs`）。
- **UNCOVERED**：真实 Foundation 在线 bootstrap/attestation/平台互操作、HTTP `PolicySnapshotSource` 适配、完整 provenance context、`FreshFactsBundle`/`FenceAttestation`/`RegistrationFacts`、Grant/ExecutionPermit 审批闭环、生产 KMS/HSM/TLS/HA/PITR 与性能 SLO。
