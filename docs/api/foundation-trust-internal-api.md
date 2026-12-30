# Foundation Trust 内部 Python API 与 CLI

`foundation_core.trust*` 与 `foundation-trust` 是 Foundation Core 的内部实现契约，服务于受控发布 TrustBundle 和完整六字段 root pin 验证。它们不是公开 HTTP 管理 API：本切片不新增网络路由、OpenAPI、Wire schema、公开错误码或 readiness；内部 `TrustError` 若未来映射到 HTTP，必须由独立公共适配层按冻结契约和 RFC 9457 设计。

## 冻结语义复用

`foundation_core.trust` 不复制 canonical JSON、digest 或 JWS 算法。`validate_trust_bundle_value`、`validate_pin_value`、`sign_trust_bundle` 与 `build_root_rotation_proof` 均调用 `foundation_contract.jsonio`、`foundation_contract.semantics` 和 `foundation_contract.snapshot` 的既有实现，并在构造或验证前后再次调用冻结的 `validate_trust_bundle`、`validate_bootstrap_pin`、`verify_root_rotation`。因此内容 digest 域、rotation digest、JWS `typ`/alg allowlist、root digest 和完整 pin→rotation→当前 root 校验都只有一个规范来源。

`BootstrapTrustPin` 必须由调用方显式提供完整六字段：`trust_domain`、`root_id`、`min_root_revision`、`root_digest`、`public_key_jwk`、`public_key_thumbprint`。digest-only、缺 JWK/thumbprint、空 pin、错误 pin、低 revision、自签/未知/test root 等由冻结 Contract 拒绝；T09 还在 Contract 通过后施加下述 pin 信任闭包。本包不会从数据库、网络、环境变量、bundle 响应或 fixture 生成/补全 pin，也没有 pin 表。

### T09 pin 信任闭包

`validate_pin_value` 在冻结 `validate_bootstrap_pin` 成功后，对已通过 Contract 结构/签名验证的 bundle 再做一次内部结构闭包检查；`publish_bundle`、发布后 app 回读和 `foundation-trust validate` 都经过它：

- pin 指向的 root 若为 `REVOKED`，不能作为 anchor；即使 bundle 仍保留历史上密码学有效的签名与 rotation proof，也返回 `unauthenticated`。
- 从 pin root 出发，只沿“old/new root 均非 `REVOKED` 且 revision 精确一致”的完整 rotation proof 扩展 anchored 集合；`REVOKED` root 不能参与新 proof 或扩展现有 anchor。
- 实际验证内容签名的 signer root 必须非 `REVOKED` 且属于 anchored 集合。每个 `ACTIVE` 或 `RETIRING` root 都必须由该 pin/rotation 链锚定；额外未锚定的非撤销 root 会被拒绝。
- 未锚定的 root 仅允许作为历史 tombstone：其状态必须是 `REVOKED`，且所有关联 signing key 也是 `REVOKED`；任一关联 key 仍非撤销则拒绝。
- 带外更换的完整六字段新 pin 若直接锚定新 root，可以通过仍保留旧 `REVOKED` tombstone 且满足上述闭合条件的 bundle。闭包约束的是“哪个 pin 可以锚定哪些成员”，并不宣称包含旧 tombstone 的历史字节永远不可验证。
- `RETIRING` 是冻结 Contract 的既有/重叠期状态，不等于已检测到泄露；未 `REVOKED` 且仍有允许用途的 key 时，Contract 仍可验证或签名。旧根实际泄露但尚未反映为撤销时，本服务无法自动识别，必须由外部运维/准入控制带外替换 pin 并推进撤销。

## 配置

`foundation_core.trust_config` 暴露 `TrustConfig`、`load_profile`、`load_trust_config` 与 `load_reader_config`：

- `FOUNDATION_TRUST_PROFILE` 必须显式设为 `isolated-local` 或 `production`。
- 发布连接只允许 `FOUNDATION_DB_USER=foundation_trust_publisher`；只读连接只允许 `foundation_core_app`。其他数据库配置继续使用 `FOUNDATION_DB_HOST`、`FOUNDATION_DB_PORT`、`FOUNDATION_DB_NAME`、`FOUNDATION_DB_SSLMODE`、`FOUNDATION_DB_CONNECT_TIMEOUT_SECONDS`、`FOUNDATION_DB_STATEMENT_TIMEOUT_MS` 与 `FOUNDATION_MIGRATIONS_DIR`，口令只经权限受限文件读取。
- publisher 的发布口令来自 `FOUNDATION_DB_PASSWORD_FILE`；发布后的独立 app 只读回验来自 `FOUNDATION_TRUST_READER_PASSWORD_FILE`。明文 `FOUNDATION_DB_PASSWORD` 与 `FOUNDATION_TRUST_READER_PASSWORD` 被拒绝；`TrustConfig.redacted()` 和异常不回显口令。
- `production` 当前 fail-closed：没有生产 KMS/HSM `TrustSigner` 实现，不能签署或发布。`FileEd25519Signer` 自身也拒绝任何非 `isolated-local` profile。

## 验证与构造函数

`foundation_core.trust` 提供以下纯验证/构造入口：

| 入口 | 结果与用途 |
| --- | --- |
| `load_protected_pin_file(path)` | 使用 `O_NOFOLLOW` 与可用的 `O_NONBLOCK` 打开，在同一 FD 上 `fstat` 并拒绝任何非普通文件，再要求权限严格 `0600`、有界大小与严格 JSON；无写端 FIFO 不会阻塞，返回显式 pin 对象，不修补、不落库。 |
| `validate_trust_bundle_value(bundle, *, effective_now, catalog_path=None)` | 返回 `ValidatedTrustBundle(content_digest, verified_kid, canonical_payload, document)`；必须至少有一个可验证的 bundle 内 CONTENT signer。 |
| `validate_pin_value(pin, bundle, *, effective_now, catalog_path=None)` | 要求非空完整 pin；先调用冻结 Contract，再执行 T09 anchor/tombstone 闭包，返回 `PinValidation(trust_domain, root_id, min_root_revision, pinned_root_revision, content_digest, verified_kid)`。无 pin 为 `configuration_error`，REVOKED pin、未锚定 signer/root 或 tombstone 带非撤销 key 为 `unauthenticated`，其余链/结构问题为 `unauthenticated` 或 `integrity_error`。 |
| `build_root_rotation_proof(old_root, new_root, old_signer, new_signer, trust_domain=None)` | 校验两个 root descriptor、signer `kid` 与其公钥，生成同时含新根 possession 与旧根 approval 的 `RootRotationProof`。service 仅允许在 `isolated-local` 调用。 |
| `sign_trust_bundle(bundle_body, signers, effective_now)` | 以给定真实 signer 为同一冻结 JCS body 按 canonical `kid` 升序生成 content signatures；逐个校验每个 signer 的 kid/JWK 对应 bundle 内 ACTIVE CONTENT key 且 root 未 REVOKED，拒绝重复 kid、rogue/错用途/公钥不匹配，并返回经 Contract 对全部 roots/keys/issuers/proofs/member 重新验证的候选 bundle。该函数不接收 pin；完整 anchor/tombstone 闭包由后续 `validate_pin_value`/`publish_bundle` 或只读验证强制。service 仅允许在 `isolated-local` 调用。 |

`effective_now` 必须是带时区的 `datetime`；CLI 接受严格 `YYYY-MM-DDTHH:mm:ss.sssZ`，缺省使用当前 UTC。有效期、not-before 与 stale 语义由冻结 Contract 决定，数据库只保存同名字段做索引/约束。

## Signer 端口

`foundation_core.trust_signing` 定义运行时检查的 `TrustSigner` Protocol：`kid`、只读 `public_jwk`、`sign_compact(*, protected, payload) -> str`。唯一随包提供的实现是 `FileEd25519Signer`：

- 只在 `isolated-local` 接受普通、非 symlink、权限严格 `0600`、大小不超过 16 KiB 的无口令 PKCS#8 PEM Ed25519 私钥；打开使用 `O_NOFOLLOW` 与可用的 `O_NONBLOCK`，随后在同一 FD 上 `fstat`/`S_ISREG` 校验，因此非普通文件（含无写端 FIFO）立即 fail-closed；`public_jwk` 由私钥派生并与候选 key 规范比较。
- 只签 allowlist 后的紧凑 JWS protected header（`alg=EdDSA`、`contract_version=1.0`、正确 `typ`/`digest_domain`/`kid`，rotation 证明还必须带 `rotation_digest`），拒绝 `jku`、`x5u`、`jwk`、`crit` 等未知/禁止成员。
- 私钥不进入环境变量、命令行参数、数据库、stdout/stderr、异常描述或 dataclass `repr`。本实现不是生产密钥托管；生产 adapter 与远程签名审计仍为 UNCOVERED。

## 服务

`foundation_core.trust_service.TrustService(config, *, reader_config=None, catalog_path=None)` 是内部事务入口：

- publisher 写入时，`config` 必须是 publisher，`reader_config` 必须是同一数据库/同一 profile 的 app；只读 app 实例不接受第二个 reader。
- `sign_bundle`、`build_rotation_proof` 与 `publish_bundle` 在 `production` 直接 fail-closed。
- `validate_bootstrap_pin`、`get_head`、`get_bundle` 可用于只读 app 配置；读取后从持久 `canonical_bytes` 解码、重新做 JCS/Contract/签名验证，不能只相信数据库摘要。
- `publish_bundle(bundle_body, signers, pin, expected_head_revision, now)` 先构造完整候选并与显式 pin 一起执行 Contract 与 anchor/tombstone 闭包验证；任何未锚定 rogue root、REVOKED pin anchor 或非法 tombstone 都在数据库写事务前拒绝。通过后才以 publisher 开启 READ COMMITTED 事务，先取得 scope 与相关 root usage advisory xact locks，核对当前 head/最高 revision、`expected_head_revision`，按新 bundle 原子 upsert roots/keys/issuers、追加 proof/bundle 并 CAS 推进 head；同一候选同时调整 root 与其 keys 的 usages 时，仅当候选 root usages 是持久集合的严格子集才在锁内先更新 keys 再收窄 root，新增、不变、扩展或超集先 root 后 keys，混合替换集合不按子集路径放行并由既有 0001 trigger fail-closed、整笔回滚。新增 proof 会在锁内检查两个 endpoint，任一持久化 root 已 `REVOKED` 就拒绝整笔事务，已经存在的同字节历史 proof 行则按不可变事实保留。
- revision 等于当前最高 revision、canonical bytes/digest 完全一致且当前 head 已指向它时，即使调用仍携带较旧的 `expected_head_revision` 也按幂等重放返回 `PublishResult(replayed=True, head_changed=False)`；同 revision 异 digest/bytes 为 `idempotency_conflict`，低 revision、head 更高或非重放的旧 `expected_head_revision` 为 `revision_conflict`。
- 提交后只通过 app 连接进入同一 `REPEATABLE READ, READ ONLY` 快照，同时读取刚提交的目标 revision 与当前 head/bundle。目标 revision 从 `canonical_bytes` 严格解析，并重新验证 canonical bytes、digest、签名、冻结 pin 校验与 T09 anchor/tombstone 闭包；若并发合法发布已把 head 推进到更高 revision，回读接受该更高 head（不得低于目标 revision）并验证它与自身 canonical bundle/digest 一致；目标 revision 缺失/改写、head 倒退或同 revision 内容不一致都不返回成功。

返回对象 `PublishResult` 仅含 `scope`、`trust_revision`、`content_digest`、`verified_kid`、`head_changed`、`replayed`；`as_dict()` 的 JSON 使用稳定键集合，不包含 pin、密钥或异常原文。

`TrustError` 的内部 `code` 仅属于 `unauthenticated`、`integrity_error`、`revision_conflict`、`idempotency_conflict`、`configuration_error`、`database_error` 六类。这不是公开错误码承诺；PostgreSQL 异常只保留安全 SQLSTATE 摘要。

## CLI

安装 `foundation-core` 后提供内部命令 `foundation-trust`：

```text
foundation-trust validate --bundle-file B --pin-file P [--effective-time T]
foundation-trust publish --bundle-body-file B --pin-file P \
  --signer-file K --signer-kid KID [--expected-head-revision N] [--effective-time T]
foundation-trust head --trust-domain D --trust-scope GLOBAL|TENANT [--tenant-id T]
foundation-trust bundle --trust-domain D --trust-scope GLOBAL|TENANT [--tenant-id T] \
  --trust-revision N [--effective-time T]
```

`validate` 仍要求显式 profile，并读取 bundle 与受保护 pin；`publish` 必须使用 publisher 写配置和 `FOUNDATION_TRUST_READER_PASSWORD_FILE`，只接受 isolated-local 文件 signer；`head`/`bundle` 只接受 app 只读配置。GLOBAL 禁止 `--tenant-id`，TENANT 必须提供它。`bundle` 成功时输出固定 JSON 成员（`status`、`operation`、scope、`trust_revision` 与 `bundle`）；scope 或 revision 不存在时 `bundle:null`，已存在时 `bundle` 为经持久 canonical bytes 重新验证的完整文档。`--trust-revision` 必须是 canonical uint64；scope/tenant 或角色错误沿用 `configuration_error` JSON 包络。成功输出单行稳定 JSON 到 stdout 并退出 0；`configuration_error` 输出安全 JSON 到 stderr 并退出 2，其余内部 Trust 拒绝退出 1。CLI 不是网络服务，也从不从命令行接收私钥/密码值。

## 未覆盖边界

本 API 不实现生产 KMS/HSM、加密密钥文件解锁、远程 signer、职责分离审计、公开 HTTP/bootstrap、调用者认证授权、TLS、HA、PITR、自动泄露检测或 `identity_epoch` 联动。旧根泄露但尚未被撤销时无法自动识别；只有 `REVOKED` root 会被闭包禁止作为 pin anchor 或在线 rotation 成员，因此受控部署必须带外更换完整六字段 pin 并推进撤销。`RETIRING` 仅是冻结 Contract 的重叠期状态，不是泄露证据。`foundation_core_app` 的 tenant setting 只控制数据库 RLS 可见性，不构成调用者、用户或 OIDC 身份认证授权。
