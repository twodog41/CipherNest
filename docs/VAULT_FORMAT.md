# CipherNest 加密文件格式

状态：实验草案 v0.9；v1 固定头、设置/项目/历史/审计负载、项目/历史/recovery 事务、主密码事务与 Windows recovery 保存已原型实现；图片手势外部包装已接入原子保存与正式 UI，仍禁止据此宣称生产安全  
目标：定义可版本化、可迁移、认证加密、支持项目级二级保护和密码学删除的本地保险库格式

v0.7 在正式发布前把全部域分离标签统一迁移为 `CipherNest` 并重新冻结公开测试向量；更早的开发版保险库不会被新版打开，且项目不承诺开发格式兼容性。

## 1. 设计原则

- 不发明加密算法，只组合成熟的密码派生、密钥派生和认证加密原语。
- 主密码不直接作为数据加密密钥。
- 每个项目拥有独立随机数据密钥。
- 受保护项目的数据密钥同时依赖保险库根密钥和二级密码。
- 审计日志的结构禁止保存密码内容。
- 所有可变结构具有显式版本；未知关键字段必须拒绝处理。
- 文件写入采用全新临时文件和原子替换，不原地修改密文。

## 2. 建议密码原语

最终采用前必须经过库和实现评审。

- 主密码 KDF：Argon2id。
- 二级密码 KDF：Argon2id，使用每个受保护项目独立 salt 和参数。
- 子密钥派生：HKDF-SHA-256。
- 认证加密：实验 v1 选择 XChaCha20-Poly1305；每次加密使用操作系统 CSPRNG 生成新的 192 位 nonce。
- 随机数：操作系统 CSPRNG。
- 密钥和 salt：256 位密钥、至少 128 位随机 salt。
- 文本编码：UTF-8；密码是否执行 Unicode NFC 规范化仍待安全与可用性评审，确定后不得在同一格式版本内改变。

不允许：

- ECB、未认证 CBC、固定 nonce、可预测随机数。
- SHA-256 等快速哈希直接处理主密码或二级密码。
- 自定义字符替换、自定义加密算法或把密码作为加密密钥直接使用。

## 3. 密钥层级

符号：

- `MP`：用户主密码。
- `K_MP`：由主密码经 Argon2id 派生的主包装密钥。
- `K_ROOT`：随机生成的 256 位保险库根密钥。
- `K_META`：由 `K_ROOT` 派生的保险库元数据密钥。
- `K_AUDIT`：由 `K_ROOT` 派生的审计日志密钥。
- `DEK_i`：项目 `i` 的随机 256 位数据密钥。
- `SP_i`：项目 `i` 的二级密码。
- `K_SP_i`：由 `SP_i` 和项目独立 salt 经 Argon2id 派生的密钥。
- `KEK_i`：用于包装 `DEK_i` 的项目密钥加密密钥。

### 3.1 保险库根密钥

```text
K_MP = Argon2id(MP, vault_salt, vault_kdf_params)

K_META = HKDF-SHA-256(
  input_key_material = K_ROOT,
  salt = vault_uuid,
  info = "CipherNest vault metadata key v1"
)

K_AUDIT = HKDF-SHA-256(
  input_key_material = K_ROOT,
  salt = vault_uuid,
  info = "CipherNest audit key v1"
)

wrapped_root_key = AEAD_Encrypt(
  K_MP,
  root_nonce,
  K_ROOT,
  canonical_root_header_without_ciphertext
)
```

修改主密码时生成新 salt 和新的 `K_MP`，只重新包装 `K_ROOT`。除非执行密钥轮换，不需要重新加密每个项目。

保险库负载使用 `K_META` 认证加密。它的关联数据使用稳定、无歧义编码的容器版本、保险库 UUID、revision、负载算法、nonce 和长度。根密钥包装字段不作为负载关联数据的一部分，避免修改主密码时被迫重新加密整个负载；根密钥包装自身由上面的独立认证加密保护。

### 3.2 普通项目

```text
KEK_i = HKDF-SHA-256(
  input_key_material = K_ROOT,
  salt = entry_id,
  info = "CipherNest ordinary entry KEK v1"
)

wrapped_DEK_i = AEAD_Encrypt(KEK_i, wrap_nonce_i, DEK_i, entry_binding_data)
secret_i = AEAD_Encrypt(DEK_i, secret_nonce_i, secret_payload_i, entry_binding_data)
```

### 3.3 受保护项目

```text
K_SP_i = Argon2id(SP_i, secondary_salt_i, secondary_kdf_params_i)

KEK_i = HKDF-SHA-256(
  input_key_material = K_ROOT || K_SP_i,
  salt = entry_id,
  info = "CipherNest protected entry KEK v1"
)

wrapped_DEK_i = AEAD_Encrypt(KEK_i, wrap_nonce_i, DEK_i, entry_binding_data)
secret_i = AEAD_Encrypt(DEK_i, secret_nonce_i, secret_payload_i, entry_binding_data)
```

受保护项目的二级密码是否正确，以 `wrapped_DEK_i` 的认证解密成功为准。不另外存储二级密码验证哈希。

保护模式变更遵循“认证后重包装”规则：普通项目启用二级保护时，先用普通包装打开原 DEK，再用新二级密码派生的 KEK 重包装；受保护项目轮换密码、参数、salt 或提示以及关闭二级保护时，必须先用现有二级密码认证打开原 DEK。事务不会生成新 DEK，也不会重新加密当前秘密或历史秘密；这些内层密文必须逐字节保持不变。每次启用或重配置都会生成独立非零 salt 和新包装 nonce。

组合函数的具体编码必须使用无歧义长度前缀或标准结构编码，不能简单拼接可变长度字节后直接解释。

### 3.4 图片手势便捷解锁包装

现有 `vault.mmpv` 容器和文本主密码流程保持不变。图片手势不直接成为保险库主密码，也不改变 `K_ROOT` 包装；它只解开一份独立、认证加密的文本恢复密码副本，再沿用现有完整保险库认证流程。

```text
gesture_bytes = CanonicalGridSequence(clicks, 16 columns, 12 rows, 6..16 points)
K_PICTURE = Argon2id(gesture_bytes, picture_salt, picture_kdf_params)
wrapped_recovery_password = AEAD_Encrypt(
  K_PICTURE,
  picture_nonce,
  UTF8(text_recovery_password),
  picture_wrapper_version || vault_uuid || SHA-256(unlock_image_bytes)
)
```

图片手势包装是独立的版本化 sidecar，最多保存：格式版本、保险库 ID、图片摘要、KDF 参数、salt、nonce、恢复密码密文和认证标签。不得保存点击坐标、网格序列、手势派生密钥或快速验证哈希。包装认证成功后仍必须完整认证 `vault.mmpv`；任一步失败均清理临时明文和派生密钥。

实验 sidecar v1 使用 Magic `CNPICT01`、版本 1 和 114 字节固定头；恢复密码密文上限 1024 字节，图片输入上限 32 MiB，手势规范编码上限 128 字节。解析器在执行 Argon2id 前验证固定头、KDF 上下限、密文长度和文件精确长度。sidecar 保存为 `vault.mmpv.picture-unlock`；图片以 SHA-256 内容寻址并保留 `.png` 或 `.jpg` 扩展名，以便本地 UI 解码。早期 `.img` 图片在被选中时原子复制为对应的真实扩展名，不改写保险库或 sidecar。

设置/替换流程必须先以当前文本恢复密码认证保险库，再重复确认手势，并以 create-only 或原子替换写入 sidecar。修改文本恢复密码后，旧 sidecar 不得继续解锁；最小安全实现是删除或禁用旧包装，要求用户重新设置。sidecar 损坏、丢失或图片变化不得影响文本恢复密码解锁。

### 3.5 多本地档案布局与兼容

- 当前 `%LOCALAPPDATA%/CipherNest/vault.mmpv` 永久作为兼容的默认档案；升级时不得移动、重命名或重写它。
- 档案目录只保存锁定页所需的非秘密元数据。新档案使用随机受限标识放入 `%LOCALAPPDATA%/CipherNest/profiles/<profile-id>/`，每个目录拥有独立 `vault.mmpv`、`.recovery`、解锁图片和图片手势 sidecar。
- 显示名称不参与路径构造；所有应用目录和档案目录都拒绝符号链接、junction 与其他 reparse point。
- 若档案清单不存在但默认 `vault.mmpv` 存在，应用必须合成“默认保险库”选项，不进行磁盘迁移。
- 删除或迁移档案前必须创建并验证加密备份；失败时保留原路径和原档案清单。

## 4. 文件总体结构

v0.1 建议采用一个小型二进制文件头和一个认证加密的结构化负载：

```text
+------------------------------+
| Magic                        |
| Container format version     |
| Header length                |
| Vault UUID                   |
| Revision number              |
| KDF algorithm and parameters |
| Vault KDF salt               |
| Root-key wrap algorithm      |
| Root-key wrap nonce          |
| Wrapped K_ROOT               |
| Payload algorithm            |
| Payload nonce                |
| Payload length               |
+------------------------------+
| Encrypted vault payload      |
| AEAD authentication tag      |
+------------------------------+
```

明文文件头只包含解锁和解析所需的信息，不包含项目数量、名称、用户名、日志时间或其他用户内容。所有影响解密安全的头字段必须作为 AEAD 关联数据进行认证。

实验 v1 的 Magic 已固定为 ASCII `MMPVAULT`，固定头长 173 字节，整数使用大端编码，负载上限暂为 64 MiB。精确字节布局、认证关联数据和限制见 [密码学与保险库格式原型](CRYPTO_PROTOTYPE.md)。这些值仍属于实验格式，不构成未来正式 v1 的兼容承诺。

## 5. 加密负载

解锁后的负载可以采用带规范编码要求的 CBOR，或其他支持严格模式的二进制格式。不得依赖允许重复键、隐式类型转换或不确定序列化的宽松解析行为。

概念结构：

```text
VaultPayload {
  schema_version,
  vault_metadata,
  settings,
  entries[],
  audit_log,
  audit_head,
  history_policy,
  format_extensions[]
}
```

### 5.1 项目元数据

```text
Entry {
  entry_id,
  created_at,
  updated_at,
  name,
  username,
  url_text,
  notes,
  tags[],
  protection_mode,
  secondary_hint,
  generator_profile,
  secondary_kdf_descriptor?,
  wrapped_dek,
  secret_blob,
  history_blobs[]
}
```

`secondary_hint` 位于已由保险库负载加密保护的元数据中，但在保险库解锁后可用于二级密码提示。它不得包含二级密码本身。

### 5.2 项目秘密负载

```text
EntrySecretV1 :=
  magic[8] = "MMPSECR1"
  secret_schema_version:u16 = 1
  password_length:u32
  password_utf8[password_length]
  pending_presence:u8                # 0=absent, 1=present
  if pending_presence == 1:
    pending_length:u32
    pending_password_utf8[pending_length]
```

该结构已实现。当前密码和待确认密码分别最多 64 KiB，必须是严格 UTF-8，但不执行 Unicode 规范化；未知 presence、截断和尾随字节均被拒绝。编码结果和解析后的字段由零化秘密容器持有，不实现 `Clone`、`Display` 或普通序列化。历史快照只允许保存已确认的旧密码，不允许带入待确认状态。

MVP 只存储文本密码。任何未来扩展必须使用新的 schema version 或可安全忽略的非关键扩展字段。

### 5.3 已实现的规范化项目密文负载 v1

当前原型没有引入宽松的通用序列化器，而是使用一个范围很窄的严格二进制编码。所有整数均为大端，所有文本均为 UTF-8 字节；任何未知版本、未知保护模式、非法 UTF-8、重复/乱序条目、重复/乱序标签、超限长度、截断或尾随字节都会被拒绝。

```text
PayloadV1 :=
  magic[8] = "MMPPAYL1"
  schema_version:u16 = 1
  settings:SettingsV1
  entry_count:u32
  entries[entry_count]

SettingsV1 :=
  theme_mode:u8                         # 0=system, 1=light, 2=dark
  accent_rgb[3]
  auto_lock_seconds:u32                 # 30..86400
  clipboard_clear_seconds:u16           # 5..600
  floating_ball_enabled:u8              # 0=false, 1=true
  motion_effects_enabled:u8              # 0=false, 1=true
  history_policy:u8                     # 0=disabled, 1=enabled
  history_max_versions:u16              # disabled 时必须为 0；enabled 时 1..256
  history_max_age_days:u16               # disabled 时必须为 0；enabled 时 0..36500，0=不限天数

EntryV1 :=
  entry_id[16]
  created_at_unix_millis:u64
  updated_at_unix_millis:u64
  protection_mode:u8                    # 0=standard, 1=secondary password
  if protection_mode == 1:
    hint_length:u32 + hint[hint_length]
    argon2_memory_kib:u32
    argon2_iterations:u32
    argon2_parallelism:u32
    secondary_salt[16]
  name_length:u32 + name[name_length]
  username_length:u32 + username[username_length]
  url_text_length:u32 + url_text[url_text_length]
  notes_length:u32 + notes[notes_length]
  tag_count:u16
  tags[tag_count] := tag_length:u32 + tag[tag_length]
  wrapped_dek_nonce[24]
  wrapped_dek_ciphertext[32]
  wrapped_dek_tag[16]
  secret_nonce[24]
  secret_ciphertext_length:u32
  secret_ciphertext[secret_ciphertext_length]
  secret_tag[16]
  history_count:u16
  history[history_count]

HistoryV1 :=
  history_id[16]
  created_at_unix_millis:u64
  reason:u8                           # 闭合枚举
  history_nonce[24]
  history_ciphertext_length:u32
  history_ciphertext[history_ciphertext_length]
  history_tag[16]

PayloadV1 tail :=
  audit_event_count:u32
  audit_events[audit_event_count]

AuditEventV1 :=
  event_id[16]
  sequence:u64
  timestamp_unix_millis:u64
  event_type:u8                       # 闭合枚举
  entry_id_presence:u8
  entry_id[16]?                       # presence=1 时
  entry_name_presence:u8
  entry_name_length:u32 + name[]?     # presence=1 时
  changed_field_bits:u16              # 只表示字段名称；V1 已分配全部位
  previous_event_mac[32]
  event_mac[32]
```

规范化规则：

- 条目按 16 字节 `entry_id` 严格递增；不允许全零 ID 或重复 ID。
- 标签被视为集合，按 UTF-8 字节严格递增；构造 API 会排序去重，磁盘解析器不会悄悄修复非规范输入。
- `name` 非空且最多 1024 字节；username 4096、URL 文本 8192、notes 64 KiB、二级提示 4096、单个标签 1024 字节。
- 每项最多 128 个标签，整个负载最多 100000 个项目且仍受外层 64 MiB 上限约束。
- `wrapped_dek_ciphertext` 必须恰好 32 字节；单个当前秘密密文最多 1 MiB。
- 每个项目最多 256 个历史快照；历史按非零 `history_id` 严格递增，每个旧秘密密文最多 1 MiB。
- 审计事件最多 100000 条，sequence 必须从 1 连续递增，首条 previous MAC 为全零，后续 previous MAC 必须等于前一条 event MAC。
- 审计事件类型和 changed-field bit 均为闭合白名单，并按事件类型限制允许的字段集合；结构中不存在旧密码、新密码、二级密码或剪贴板值字段。
- V1 的 `changed_field_bits` 已分配全部 16 位；未来若要增加字段位，必须提升格式版本，不能复用现有位。
- 设置采用固定 17 字节编码；未知主题/布尔/历史模式、非规范 disabled 字段和越界超时均被拒绝。
- 二级描述符只可能出现在保护模式 1，salt 不得全零，KDF 参数必须先通过资源上下限校验。
- `url_text` 仅是数据；本 schema 不授予打开链接或调用网络栈的能力。

项目 DEK 包装、当前秘密和历史秘密使用三个不同 AAD 域，并绑定 vault ID、entry ID；历史还绑定 history ID、时间和原因。普通与二级 DEK 包装也使用不同 AAD 域。因此密文不能在保险库、项目、当前/历史角色或普通/二级保护模式之间替换。设置和历史保留策略现已并入外层加密负载；由于格式仍处于未发布实验阶段，payload v1 仍不能视为正式兼容承诺。

## 6. 审计日志格式

审计事件允许的字段应采用白名单：

```text
AuditEvent {
  event_id,
  sequence,
  timestamp,
  event_type,
  entry_id?,
  entry_name_snapshot?,
  changed_field_names[],
  previous_event_mac,
  event_mac
}
```

禁止出现在审计事件中的字段：

- 当前密码、旧密码、待确认密码。
- 主密码、二级密码、派生密钥或数据密钥。
- 剪贴板内容。
- 二级密码提示的答案。

`event_mac` 可由 `K_AUDIT` 计算，用于检测事件缺失、修改和重排。它不能对拥有保险库根密钥的恶意授权用户提供不可抵赖性。

当前常规 CI 对完整规范负载和项目秘密执行全部截断点、逐字节逐位变异、尾随字节、固定种子随机输入以及集合/长度炸弹测试；被接受的结构必须重新编码为逐字节相同结果。外层固定头的每一位也会在不执行 Argon2id 的预认证解析路径中变异，以确认算法参数和长度上限先于高成本派生生效。该有界语料不替代发布前的独立覆盖引导模糊运行。

当前原型已使用 HMAC-SHA-256 实现从 sequence 1 开始的完整链验证。HMAC 输入是精确的规范事件体并包含 previous MAC；“密码已修改”只表现为 `PASSWORD` 字段位，不存在保存旧值或新值的 API。结构解析成功不代表日志可信，正式结构化打开路径还必须派生 `K_AUDIT` 并验证整条链。

保护模式或二级凭据包装配置变化使用 `PROTECTION` 字段位；提示文本的出现、消失或内容变化另外使用 `SECONDARY_HINT`。即使只有二级密码本身被轮换，审计中也只出现 `PROTECTION`，不存在能够保存旧/新二级密码的字段。

恢复操作使用全局 `RecoveryRestored` 事件和唯一的 `VAULT_CONTENTS` 字段位。它不保存恢复出的设置、项目、密码、原 revision 或其他值。

如果用户设置独立日志查看密码，应另行定义日志视图密钥包装层。该功能不能改变“日志数据结构不得包含密码”的规则。

## 7. 密码历史格式

- 每个历史快照必须属于明确的 `entry_id`。
- 历史快照使用项目数据密钥或从项目数据密钥派生的历史密钥认证加密。
- 受保护项目的历史只能在二级密码成功解开项目数据密钥后读取。
- 保留策略同时支持最大数量和最大天数，并在保存事务内执行。
- 历史默认关闭；启用时版本数必须为 1..256，天数为 0 时仅执行版本数上限。
- 审计日志只记录“生成、删除或清理了历史版本”，不记录历史密码内容。

历史快照概念结构：

```text
HistorySnapshot {
  history_id,
  created_at,
  reason,
  nonce,
  encrypted_previous_secret,
  authentication_tag
}
```

显式删除支持一个 snapshot ID 或全部历史，并产生 `HistoryPruned`。历史恢复必须先解开项目 DEK；选中快照从历史中移除并成为当前密码。若历史策略仍启用，被替换的当前确认密码会以新 history ID 和 `HistoryRestore` 原因重新加密保存，再执行数量/天数限制。

## 8. 密码学删除语义

删除项目的当前保险库事务必须：

1. 删除 `wrapped_DEK_i`。
2. 删除 `secret_blob` 和全部 `history_blobs`。
3. 删除所有仅用于该项目的二级 KDF 描述符和包装 nonce。
4. 添加不含密码的审计墓碑事件。
5. 写入全新临时保险库，验证后原子替换当前文件。
6. 清理进程内仍存在的 `DEK_i`、`K_SP_i` 和秘密明文。

该语义只保证新的当前有效保险库不再拥有解密项目所需的包装密钥。它不保证删除旧备份、系统快照、崩溃转储、SSD 历史块或攻击者此前复制的文件。

正式删除命令已经执行步骤 1 至 6：删除整个项目对象并追加无密码墓碑，经 revision/recovery 保存事务提交后撤销该项目全部授权租约并清理界面状态。受保护项目必须先验证当前二级密码，用户还必须精确输入认证后的档案名称。`.recovery` 有意保留上一个有效版本，因此恢复旧版本会令已删除项目重新出现，确认界面会明确警告。

## 9. 保存事务与恢复

正常保存：

1. 在内存中构造新的规范化负载。
2. 增加保险库 revision。
3. 使用全新 payload nonce 加密。
4. 写入与目标文件位于同一目录的随机临时文件。
5. 刷新文件内容并重新读取验证头、长度和 AEAD 标签。
6. 保留有限的上一个有效加密版本作为崩溃恢复文件。
7. 原子替换当前文件并刷新目录元数据（平台支持时）。
8. 清理临时缓冲区。

失败时不得把未完整写入的文件作为当前保险库。启动时若检测到恢复文件，应显示 revision、修改时间和完整性状态，由用户选择恢复。

### 9.1 当前 Windows 原子写入原型

已实现的低层保存边界只接收完整加密容器字节和调用方提供的完整容器认证函数：

1. 要求绝对目标路径，解析并固定父目录；拒绝现有目录目标和 reparse-point 目标。
2. 在写盘前先认证候选容器，失败则不创建临时文件。
3. 使用 Windows CNG 生成 128 位随机临时名，并通过 `OpenOptions::create_new(true)` 在同一目录独占创建。
4. 完整写入后调用 `File::sync_all`，关闭句柄，再读取临时文件。
5. 同时要求回读字节与候选逐字节相同，并再次认证完整容器。
6. 调用 `MoveFileExW`，只使用 `MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH`；不允许跨卷复制回退。
7. 任一替换前步骤失败时保留当前目标，并尽力清理只含密文的临时文件。

桌面组合层先执行结构化打开，同时验证外层 AEAD、规范化 payload 和审计 HMAC 链；Windows 平台层不接触主密码、根密钥或明文。

首次创建入口只接受不存在的目标，发现已有文件就拒绝，不能被当作绕过 revision 检查的覆盖入口。更新事务会持有一个不可共享的同目录 save-lock 侧车句柄，从调用方读到的 `(vault ID, revision)` 重新比较当前文件。候选必须属于同一保险库且恰好高一个 revision。替换当前文件前，事务先把当前已认证容器原子保存为唯一 `.recovery` 文件；如果随后失败，当前文件保持旧版本而 recovery 也包含同一个有效旧版本。测试已在临时创建、写完、刷新后、回读认证后、替换前以及 recovery 完成后注入中断。

桌面组合层能够分别用当前密码与 recovery 密码认证两个文件，显示其 revision、项目数量和尽力读取的修改时间。两者必须具有相同 vault ID 和相同根密钥；这样即使修改主密码后 recovery 仍使用旧密码，也能安全确认归属。检查结果持有被用户看到的精确密文字节，只有消费显式确认类型后才能恢复。

恢复不会直接把较低 revision 文件覆盖为当前文件。核心只取 recovery 的设置和项目集合，保留当前完整审计链，追加无值 `RecoveryRestored` 事件，并以当前主密码生成当前 revision+1 候选。正常保存事务随后把还原前的当前版本放入 `.recovery`，因此用户仍可撤销恢复。

启动时 recovery 提示界面已实现；替换后的目录句柄刷新和真实断电设备测试尚未完成。save-lock 只协调遵循本协议的 CipherNest 进程，不能阻止同权限恶意进程直接篡改文件。

## 10. 防回滚限制

保险库 `revision` 可以提示文件是否较旧，但完全离线系统无法只依靠同一个可复制文件同时满足：

- 用户自由恢复旧备份；以及
- 密码学上绝对拒绝攻击者回滚到旧文件。

MVP 应在导入较低 revision 的同一保险库时醒目提示，而不是声称能够绝对防回滚。未来可选使用操作系统安全存储保存最后 revision，但这会降低便携性并引入新的平台依赖。

## 11. 资源和解析限制

正式格式必须规定：

- 文件最大尺寸。
- 项目、标签、历史和日志事件最大数量。
- 每个文本字段的最大 UTF-8 字节数。
- KDF 内存、迭代和并行度参数的安全上下限，防止恶意文件导致资源耗尽。
- nonce、salt、UUID 和密文的精确长度。
- 重复键、未知关键字段、尾随字节和整数溢出的拒绝规则。

在验证完整性和边界之前，不得根据文件内容分配不受限制的内存。

## 12. 版本与迁移

- 容器版本负责文件头和解锁流程变化。
- 负载 schema 版本负责保险库内部结构变化。
- 项目秘密 schema 版本负责密码内容结构变化。
- 读取器必须拒绝高于自身支持版本的关键结构，不得猜测解析。
- 迁移前创建已验证的加密备份；迁移成功后保留旧版本直到用户确认。
- 加密算法升级应通过重新包装或显式全库轮换完成，不在读取时静默改变格式。
- 图片手势 sidecar 和档案清单具有独立版本；升级它们不得静默改写保险库容器。

## 13. 必需测试向量

正式 v1 格式发布前必须公开：

- 主密码派生和根密钥包装测试向量。
- 普通项目和受保护项目的 DEK 包装测试向量。
- 正确及错误二级密码的认证解密测试。
- 文件头任意单比特修改导致失败的测试。
- 密文、标签、nonce、长度和 revision 篡改测试。
- Unicode、空字符串、最大长度和非法 UTF-8 测试。
- 保存中断、旧版本恢复和密码学删除测试。
- 不同实现或不同语言之间的互操作测试。

测试向量只能使用公开的虚构密码和固定随机数，绝不能来自真实保险库。

## 14. 尚未锁定的格式决策

- XChaCha20-Poly1305 已作为实验 v1 选择；正式格式仍需独立评审后确认。
- 当前严格二进制 payload 编码是否成为正式格式，还是迁移到确定性 CBOR。
- 密码字符串是否执行 Unicode NFC 规范化。
- 根负载采用整体加密还是分段记录加密。
- 审计日志查看密码的独立密钥层。
- 便携模式下保险库路径和恢复文件命名规则。
- 图片手势 sidecar 的精确二进制布局、文件上限和公开互操作测试向量。

这些项目在安全评审和原型测试完成前不得标记为最终 v1。
