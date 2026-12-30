# TrustBundle 内部发布、轮换与泄露恢复

本文是 OP310/T09 的内部运行手册，适用于 `foundation-trust` CLI 与 `foundation_core.trust_service.TrustService`。它不是公开在线服务说明，不提供 HTTP 端点，也不替代冻结 Wire Contract。API 细节见 [Foundation Trust 内部 Python API 与 CLI](../api/foundation-trust-internal-api.md)，数据库迁移见 [Foundation Trust 迁移与恢复](../migrations/foundation-trust.md)。

## 安全前提

- 当前只有 `FOUNDATION_TRUST_PROFILE=isolated-local` 可以使用真实 Ed25519 `FileEd25519Signer`。`production` 没有 KMS/HSM/远程 signer adapter，签名和发布直接 fail-closed；不能把本地文件 signer 宣称为生产托管。
- 私钥文件必须是普通、非 symlink、无口令 PKCS#8 PEM，权限严格 `0600`；不得放入环境变量、命令参数、数据库、日志或异常。pin 文件也必须是普通、非 symlink 且权限严格 `0600` 的显式文件，含冻结 Contract 的完整六字段，缺字段或占位符不会被读取器补齐。
- 写入使用 `foundation_trust_publisher`，其口令只经 `FOUNDATION_DB_PASSWORD_FILE` 读取；提交后回验必须使用同一数据库的 `foundation_core_app`，口令来自 `FOUNDATION_TRUST_READER_PASSWORD_FILE`。migrator 不发布，publisher 不 migrate/health，app 对 trust 表只读。
- `foundation.tenant_id` 只是 PostgreSQL RLS 的租户范围设置，用于读取/写入相应 TENANT scope；它不是调用者认证、用户身份、OIDC 授权或管理权限。
- 发布前必须停止同一 scope 的旧脚本并明确当前 head。数据库以 READ COMMITTED、scope advisory lock、expected-head CAS、不可变 bundle/proof、单调 revision/head 和严格角色 ACL 做最后防线；任何失败都不留下部分 bundle、head 或权限更新。

## 验证现有 bundle

`validate` 不连接数据库，但要求显式 profile；它读取受保护 pin 和候选/已存 bundle，先复用冻结 `foundation_contract`，再执行 T09 pin anchor/tombstone 闭包：

```bash
export FOUNDATION_TRUST_PROFILE=isolated-local
uv run --project core --frozen foundation-trust validate \
  --bundle-file /run/secrets/trust-bundle.json \
  --pin-file /run/secrets/bootstrap-trust-pin.json \
  --effective-time 2026-12-30T08:00:00.000Z
```

成功时 stdout 只有稳定 JSON（domain/root/revision/digest/kid）；`configuration_error` 退出 2，其余 Trust 拒绝退出 1。pin 缺失、非完整六字段、digest-only、错 digest/thumbprint/domain、低于最低 root revision、无有效 CONTENT key、错签名、未知/自签/test root 都必须拒绝，不得通过编辑响应重试补根。闭包还要求：`REVOKED` root 不能作为 pin anchor；验证签名的 root 必须非 `REVOKED` 且由 pin/非撤销 rotation 链锚定；每个 `ACTIVE`/`RETIRING` root 都必须被锚定；未锚定 root 只可作为 `REVOKED` tombstone，且其全部 signing key 必须同为 `REVOKED`。

## 首次发布或正常推进

1. 从冻结 Contract 构造完整候选 `bundle_body`，在显式 `effective_now` 窗口内确定新的 bundle `trust_revision`、roots/keys/issuer trusts 与 rotation proofs。发布前 service 会逐个验证完整候选的每个 root/key/issuer/proof member，并确认每个所选 signer 都映射到 ACTIVE 且未撤销 root 下的 CONTENT key；随后显式 pin 的 anchor/tombstone 闭包会拒绝未锚定的额外 `ACTIVE`/`RETIRING` rogue root、`REVOKED` pin anchor，以及仍含非 `REVOKED` key 的未锚定 tombstone。未选 signer 不会因不在 `signers` 列表而跳过 member 验证。root/key 的数据库身份与公钥不可原地替换；同一 root/key revision 不能改内容；元数据变化需要更高 `root_revision`/`key_revision`。若候选 root usages 是持久集合的严格子集，repository 会按依赖顺序先更新 key 再收窄 root 并在单事务原子应用；新增、不变、扩展或超集先 root 后 keys；混合替换集合仍由既有 trigger fail-closed 并整笔回滚。
2. 对已有 scope，先以 app 只读命令确认当前 head：

   ```bash
   export FOUNDATION_DB_USER=foundation_core_app
   export FOUNDATION_DB_PASSWORD_FILE=/run/secrets/trust-app.pw
   uv run --project core --frozen foundation-trust head \
     --trust-domain foundation --trust-scope GLOBAL
   ```

3. 准备 publisher 写配置、app reader 文件、受保护 pin 与 isolated-local 私钥，再执行发布。新 scope 的 `expected_head_revision` 必须省略（表示当前无 head）；已有 head 必须显式给出刚读到的最高 `trust_revision`：

   ```bash
   export FOUNDATION_TRUST_PROFILE=isolated-local
   export FOUNDATION_DB_USER=foundation_trust_publisher
   export FOUNDATION_DB_PASSWORD_FILE=/run/secrets/trust-publisher.pw
   export FOUNDATION_TRUST_READER_PASSWORD_FILE=/run/secrets/trust-app.pw
   uv run --project core --frozen foundation-trust publish \
     --bundle-body-file /run/secrets/trust-next-body.json \
     --pin-file /run/secrets/bootstrap-trust-pin.json \
     --signer-file /run/secrets/trust-ed25519.pem \
     --signer-kid new-content-key \
     --expected-head-revision 7 \
     --effective-time 2026-12-30T08:00:00.000Z
   ```

4. 结果必须报告 `status=ok`、scope、revision、digest、`verified_kid`。相同 revision、canonical bytes、digest 一致且当前 head 已指向它时，即使重试携带较旧的 expected head 也返回幂等重放（`replayed=true`、`head_changed=false`）；同 revision 异 digest/bytes 为 `idempotency_conflict`；非重放的旧 expected head、head 已更高或低 revision 为 `revision_conflict`。提交后的 app 回读在同一个 `REPEATABLE READ, READ ONLY` 快照读取目标 revision 与当前 head；若另一合法发布已将 head 推进到更高 revision，只要目标 immutable bundle 可重验且新 head 与自己的 canonical bundle/digest 一致，本次发布仍回读成功。不得自动加 revision 重试 CAS 冲突；先重新读 head 并判断候选是否仍应发布。

首次根信任必须由受控部署先离线/带外形成完整 pin；服务只验证显式 pin，不自签建根，也不把数据库行当作 pin 权威。

## 正常轮换、双签与退役

正常轮换使用“新根与新 key、双签/rotation proof、切换、退役旧材料”的单调过程：

1. 构造新 root/key descriptor，分别校验其冻结 `root_digest` 与公钥。使用 Python API `TrustService.build_rotation_proof` 由新根产生 possession proof、旧根产生 approval proof；任一证明缺失、错 typ/kid/domain/digest、公钥不匹配或参与 root 为 `REVOKED` 都必须拒绝。旧 pin 只有在 pin root 未撤销、当前 signer root 由完整非撤销链锚定且所有非撤销 root 都落在该 anchor 集合时才可继续验证。数据库发布事务在写入一条尚不存在的 proof 前，也会在锁内检查 endpoint：任一持久化 root 已 `REVOKED` 则整笔事务拒绝；先前已存在的同字节历史 proof 行可保留供 tombstone/history 使用。
2. 在 overlap bundle 中发布新 CONTENT key，并使用 Python API `TrustService.sign_bundle` 的真实 signer 列表对新 key 必选签名，需要双签时再加入仍 ACTIVE 且用途包含 CONTENT 的旧 key。CLI `publish` 仅接受一个文件 signer；需要双签时使用内部 Python API，不能伪造第二签名。
3. 使用更高 bundle `trust_revision` 与匹配的 expected head 发布新信任，附完整 proof；随后再发布更高 revision 将旧 key/root 置为 `RETIRING`，最终置为 `REVOKED`。`RETIRING` 只是冻结 Contract 的既有/重叠期状态，不是已发现泄露：处于该状态且仍有允许用途 ACTIVE key 的 root 仍按 Contract 参与验证/签名；`REVOKED` 则是不可再修改的终态，不能复活或改写，也不能删除历史 root/key/proof/bundle。
4. 每次切换后以 app 身份 `head` 与 `bundle` 回读，再离线/带外验证。重叠期可用原 pin 验证被完整非撤销链锚定的新材料；最终 `REVOKED` 后，原 pin 因 pin root 已撤销而失败，新 pin 仍可验证保留完整 `REVOKED` tombstone 的 bundle。TENANT scope 必须带正确 `--tenant-id`。

`identity_epoch` 不由此流程自动推进；需要旧 Envelope/session/本地快照失效时，由 T07/T15 联合路径完成并单独验收。

## 旧根泄露：无法自动检测，必须带外换 pin

本切片没有泄露检测器。旧根实际泄露但尚未被 `REVOKED` 时，服务无法从密码学材料区分它与正常 `ACTIVE`/`RETIRING` root；旧 pin 仍可能依冻结 Contract 与 anchor 闭包验证通过。发现或合理怀疑泄露时，必须按已泄露处理并停止该 root/key 继续签发，由外部运维流程带外更换 pin 并推进撤销；不能等待服务自动判定。

1. 立即停用相关 signer 文件与 publisher 运行入口；保全审计证据但不得复制私钥值到报告、日志、命令历史或数据库。
2. 由独立受控的部署/安全流程带外生成并下发**新的完整六字段 `BootstrapTrustPin`**，指向新的受信根及更高最低 revision。禁止从在线响应、TLS 对端、默认值或旧 pin 自动补字段。若新 pin 直接锚定新 root，而旧 root 仍为未锚定的 `RETIRING`/`ACTIVE`，闭包会拒绝该 bundle；恢复 bundle 必须按下一步把旧 root 及关联 key 全部推进为 `REVOKED` tombstone。
3. 用新受信 root/signer 构造更高 bundle revision；新 pin 必须独立匹配全部六字段。发布撤销旧 root/key 的 bundle，旧根泄露后不得继续用其 approval proof 授权在线切换。撤销后的旧 root 即使仍在 bundle 中保留历史上密码学有效的 proof/签名，也不能再由旧 pin 作 anchor；它只能作为未锚定 `REVOKED` tombstone 保留，并且关联 signing key 必须全部 `REVOKED`。
4. 更新受保护部署文件中的 pin，使其成为唯一受保护 pin，并在部署侧停用旧 pin 的分发/准入路径；清退旧 signer/凭据并按外部密钥托管流程销毁。对已发布撤销的新 bundle，服务会因旧 pin root 为 `REVOKED` 而拒绝旧 pin；新 pin 则可通过直接锚定新 root 验证同一 bundle 中的合法 tombstone。闭包并未让所有包含历史事实的字节永久失效：旧 bundle 若仍描述未撤销状态，旧 pin 仍可能按其内容验证通过；关键是哪个完整六字段 pin 被允许作为 anchor，以及部署是否已停用旧 pin。本服务仍不实现 KMS/HSM、硬件隔离或托管销毁。
5. 由 T07/T15 联合推进所需 `identity_epoch` 并使旧 Envelope/session/本地快照失效。该联动目前为 UNCOVERED，不能宣称本 CLI 已自动完成。

## 故障与清理

- 发布/回读失败时停止后续写入；不得删除 bundle/proof/撤销事实、降低 head/revision、修改 history 或通过临时降权让 publisher 取得 DELETE/DDL。按迁移文档前向修复。
- 临时 pin/口令/私钥文件只放权限受限目录，使用完按部署 secret 流程销毁；本包不会持久化或打印它们。真实 CI 将 publisher 随机口令写入 `RUN_TMP/secrets/trust-publisher.pw`（`0600`），把 `TMPDIR`、uv cache 与 Python 安装目录定向到本次私有临时树，并在 EXIT/信号时精确清理本次 Compose project 的容器、卷、网络和临时目录。
- 生产 KMS/HSM、密钥托管/销毁、远程 signer 审计、公开 HTTP 管理发布端点、调用者认证授权、TLS、HA、备份/PITR、自动泄露检测、`identity_epoch` 联动、完整 bootstrap 与生产部署均保持 UNCOVERED。
