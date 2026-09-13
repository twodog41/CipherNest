# 密码学与保险库格式原型

状态：里程碑 2B 核心原型已实现，禁止用于真实秘密  
日期：2026-09-05  
范围：秘密容器、KDF、密钥层级、AEAD、规范化项目/历史/审计负载、主密码事务、revision/recovery 保存和公开测试向量

## 1. 锁定的原型依赖

| 用途 | 依赖 | 锁定版本 | 启用的关键能力 |
|---|---|---:|---|
| 主/二级密码 KDF | RustCrypto `argon2` | 0.6.0 | `alloc`、`parallel`、`zeroize` |
| 子密钥派生 | RustCrypto `hkdf` | 0.13.0 | HKDF-SHA-256 |
| HMAC 状态清理 | RustCrypto `hmac` | 0.13.0 | `zeroize` |
| 哈希 | RustCrypto `sha2` | 0.11.0 | SHA-256 |
| AEAD | RustCrypto `chacha20poly1305` | 0.11.0 | XChaCha20-Poly1305、`zeroize` |
| 内存清理 | RustCrypto `zeroize` | 1.9.0 | `alloc` |

全部依赖使用精确版本并记录在 `Cargo.lock`。它们不提供 HTTP、遥测、更新或远程资源加载功能。Argon2 0.6.0 于 2026-08-27 发布；冻结向量已验证它与此前候选版本产生相同输出。

## 2. KDF 参数策略

格式只接受 Argon2id v1.3 和 32 字节输出：

- 新保险库默认：64 MiB、3 次迭代、4 lanes，即 RFC 9106 的内存受限推荐配置。
- 导入安全下限：19 MiB、2 次迭代、1 lane。
- 解析上限：256 MiB、10 次迭代、16 lanes。
- salt：固定 16 字节，每个保险库和每个受保护项目必须独立随机生成。

上下限在进入 Argon2 分配前验证，避免恶意文件要求不受限内存或 CPU。默认值后续仍要在支持的 Windows 设备上校准；校准只能在格式允许范围内产生参数。

密码按调用方提供的字节原样派生。当前没有 Unicode 规范化；正式格式必须先完成中文、组合字符和跨输入法测试，再冻结这一策略。

## 3. 秘密内存容器

`SecretBytes` 和 `SecretKey` 具有以下约束：

- 获取所有权后在 `Drop` 时使用 `zeroize` 覆盖内存。
- `Debug` 永远显示 `[REDACTED]`。
- 不实现 `Clone`、`Display`、相等比较或序列化。
- 只有显式 `expose_secret` 借用能够读取内容。
- 256 位密钥放在堆分配中，减少 Rust move 造成的大块栈复制。
- CSPRNG 失败或返回全零密钥时不返回部分密钥。

这些措施是内存卫生，不是绝对防护。它们不能保证清除编译器临时值、寄存器、GUI 缓冲、页面文件、崩溃转储或高权限进程已读取的副本，也没有使用 `VirtualLock`/`mlock`。

## 4. 密钥层级

- `K_MP = Argon2id(master_password, vault_salt, params)`。
- `K_ROOT` 由 Windows CNG 随机生成，并由 `K_MP` 使用 XChaCha20-Poly1305 包装。
- `K_META` 与 `K_AUDIT` 从 `K_ROOT`、保险库 ID 和互不相同的 HKDF info 派生。
- 普通项目 KEK 从 `K_ROOT`、entry ID 和普通项目 info 派生。
- 二级项目先派生 `K_SP_i`，再从固定宽度 `K_ROOT || K_SP_i`、entry ID 和受保护项目 info 派生 KEK。
- 项目 DEK 只有在对应 KEK 的认证解密成功后才可使用；没有独立的快速二级密码验证哈希。

所有 AEAD 调用强制非空关联数据。错误密码、错误密钥、错误关联数据、密文或标签修改在密码学层统一返回认证失败。

## 5. 实验 v1 容器

实验容器使用大端整数。固定头为 173 字节：

| 偏移 | 长度 | 字段 |
|---:|---:|---|
| 0 | 8 | Magic：`MMPVAULT` |
| 8 | 2 | 容器版本：1 |
| 10 | 4 | 固定头长度：173 |
| 14 | 16 | 非零保险库 ID |
| 30 | 8 | 非零 revision |
| 38 | 1 | KDF：Argon2id |
| 39 | 4 | Argon2 内存 KiB |
| 43 | 4 | Argon2 迭代次数 |
| 47 | 4 | Argon2 lanes |
| 51 | 16 | 保险库 KDF salt |
| 67 | 1 | 根密钥包装算法 |
| 68 | 24 | 根密钥包装 nonce |
| 92 | 32 | 包装后的根密钥密文 |
| 124 | 16 | 根密钥包装标签 |
| 140 | 1 | 负载算法 |
| 141 | 24 | 负载 nonce |
| 165 | 8 | 负载密文长度 |
| 173 | N | 负载密文，当前上限 64 MiB |
| 173+N | 16 | 负载标签；此后禁止尾随字节 |

根密钥 AAD 认证容器标识、版本、头长度、保险库 ID、KDF 算法/参数/salt 和包装算法。负载 AAD 认证容器标识、版本、头长度、保险库 ID、revision、负载算法和长度。nonce 由 AEAD 运算自身绑定，不在 AAD 中重复。

解析器先验证固定长度、版本、算法、KDF/负载资源上限和总文件长度，再执行昂贵 KDF 或分配负载。未知关键值一律拒绝，不接受尾随字节。

## 6. 已验证行为

- 主密码、根密钥包装和不透明负载可以创建并重新认证打开。
- 错主密码不能打开根密钥。
- 错二级密码不能打开受保护项目 DEK。
- 更改保险库 ID、revision、负载密文、标签或关联数据会失败。
- 弱/过大 KDF 参数、未知算法/版本、全零保险库 ID/revision、截断和尾随数据会被拒绝。
- 用途不同的 HKDF 子密钥互不相同。
- 公开冻结向量在依赖升级后逐字节复验。
- 低层主密码重包装先认证完整旧容器；更换 KDF salt、参数和包装 nonce 后，保险库 ID、revision、根密钥、负载密文及负载标签保持不变。
- 规范化项目密文负载可以确定性往返；重复/乱序条目、未知保护模式和尾随字节被拒绝。
- 普通项目与二级项目使用互斥的结构表示，二级提示和 Argon2 描述符只存在于二级项目。
- 当前秘密与密码历史具有独立 schema 和 AAD 域；历史快照不能携带待确认密码状态。
- 审计事件只能表达闭合事件类型与该类型允许的改变字段名，并由根密钥派生的审计密钥形成 HMAC-SHA-256 链。
- 结构化打开路径同时验证外层 AEAD、规范化负载和完整审计链。
- Windows 保存边界在临时文件创建前及回读后分别认证容器；更新还校验保险库 ID 与预期 revision，并保留一个已认证 recovery。
- 设置采用固定规范编码并随外层负载认证：主题/强调色、自动锁定、剪贴板清理、悬浮球开关与历史策略均拒绝未知或越界值。
- 创建、修改与密码学删除候选令 revision 增加 1 并追加无密码审计事件；受保护项目修改必须成功解开二级 DEK。
- 密码修改在历史启用时保存旧确认密码，按版本数和可选天数清理；清理使用独立审计事件。
- 单条/全部历史清理和历史恢复均为独立候选事务；历史恢复不会绕过受保护项目的二级密码。
- recovery 恢复分别认证当前/恢复密码、vault ID 和根密钥，不安装旧 revision；恢复内容成为当前 revision+1，同时保留当前审计链。

### 6.1 主密码重包装事务

`rewrap_master_password_v1` 首先使用当前主密码打开并认证根密钥和完整负载。只有成功后才生成新的 16 字节 salt 和 24 字节包装 nonce、派生新的 `K_MP` 并重新加密同一个 `K_ROOT`。它复制偏移 173 之后的现有负载密文及标签，不重新加密项目数据。

这是低层密码学原语，不自行写磁盘或写审计事件。业务层使用 `prepare_master_password_change_v1`：先以旧密码完成结构化认证，追加不含密码内容的 `MasterPasswordChanged` 审计事件，以全新 payload nonce 令 revision 增加 1，再重包装同一个根密钥。返回值仍只是内存候选，必须交给带预期 revision 和 recovery 的保存事务提交。

### 6.2 规范化项目密文负载

`VaultPayloadV1`、`VaultSettingsV1`、`EncryptedEntryV1`、`EntrySecretV1`、`EncryptedHistoryV1` 和 `AuditEventV1` 固化了严格业务包络。构造器把条目、历史和集合式标签变成唯一顺序；磁盘解析器只接受已经规范化的顺序，不会静默改写恶意输入。项目名称、用户名、URL 文本、notes、标签和二级提示只位于外层已加密负载中；当前密码和历史密码还分别位于由项目 DEK 保护且用途隔离的内层密文中。

精确布局与上限见 [加密文件格式](VAULT_FORMAT.md#53-已实现的规范化项目密文负载-v1)。审计结构从类型层面没有旧/新密码值字段；解析后的链仍必须在结构化打开阶段使用 `K_AUDIT` 认证，不能只因二进制格式合法就信任。

### 6.3 Windows 原子替换边界

平台实现使用绝对路径、已解析父目录、CNG 随机临时名和原子 `create_new`。写入后执行 `sync_all`、关闭、回读逐字节比较和第二次调用方认证，再以同目录 `MoveFileExW(REPLACE_EXISTING | WRITE_THROUGH)` 替换。桌面组合层传入结构化 v1 认证，使平台层只看到密文。

新建入口只能写不存在的目标，不能覆盖已有库。更新入口在不可共享的同目录 save-lock 生命周期内重新读取并认证当前文件，比较调用方捕获的 `(vault ID, revision)`，只接受同一保险库且恰好高一版的候选；随后先原子写入唯一 `.recovery`，再替换当前文件。

已解锁会话的新建项目不保留主密码。`OpenedVault` 保存完整认证过的 KDF/salt/根密钥包装绑定和根密钥；候选生成会重新认证当前 payload，提交后会核对不可变根绑定、下一 revision、payload AEAD、规范编码、完整审计链和新项目 ID。磁盘当前密文与解锁时密文不完全一致时拒绝提交，从而避免静默覆盖并发修改。

测试钩子覆盖临时文件创建后、写完后、刷新后、回读认证后、替换前，以及 recovery 已提交但当前文件尚未替换的中断。前五种情况下当前文件不变且临时文件被清理；后一种情况下当前文件和 recovery 都是旧的有效版本。桌面组合层和正式 UI 已实现 recovery 启动检测、认证检查、显式确认和恢复提交；尚未实现目录句柄刷新以及真实设备断电/磁盘写满测试，因此不能声称已经通过完整崩溃恢复门槛。

## 7. 明确未完成

- 保护模式切换和二级密码/提示重配置已经实现为 DEK 重包装事务；当前秘密和历史密文不被重新加密。正式 Slint UI 已接入二级提示与认证、单项目 10 秒查看租约和查看后复制；复制密码由后端直接交给条件剪贴板，不进入复制 DTO。
- 启动时 recovery 提示界面已实现；目录句柄刷新和跨备份回滚提示尚未实现。
- 正式解锁服务已经把结构化认证成功的 `OpenedVault` 转换为 `mmp-app` 内部签发的 `VerifiedUnlock`；主密码不驻留，根密钥与会话一起在锁定时释放。Slint UI 通过工作线程调用该入口，并只接收认证后的最小档案摘要。
- 常规 CI 已加入无外部依赖的有界恶意解析语料：复杂项目/历史/审计负载与项目秘密覆盖全部截断点、逐字节逐位变异、尾随数据、长度/集合炸弹及固定种子随机输入；外层 173 字节头覆盖全部单比特变异，并确认长度/KDF 资源错误在 Argon2id 前拒绝。尚未建立独立长时间覆盖引导模糊任务、真实断电/磁盘写满实验或独立密码学评审。
- AEAD 库内部可能创建无法由本项目直接验证清理的短期临时值。

因此本里程碑只能用于设计评审和虚构数据测试。

## 8. 依据

- [RFC 9106：Argon2](https://www.rfc-editor.org/rfc/rfc9106)
- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [RustCrypto Argon2 0.6.0](https://docs.rs/argon2/0.6.0/argon2/)
- [RustCrypto ChaCha20Poly1305 0.11.0](https://docs.rs/chacha20poly1305/0.11.0/chacha20poly1305/)
- [RustCrypto HKDF 0.13.0](https://docs.rs/hkdf/0.13.0/hkdf/)
- [RustCrypto zeroize 1.9.0](https://docs.rs/zeroize/1.9.0/zeroize/)
- [Rust `OpenOptions::create_new`](https://doc.rust-lang.org/std/fs/struct.OpenOptions.html)
- [Rust `File::sync_all`](https://doc.rust-lang.org/std/fs/struct.File.html)
- [Microsoft `MoveFileExW`](https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-movefileexw)
