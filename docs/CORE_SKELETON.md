# Rust 安全核心骨架

状态：里程碑 2C 已实现  
日期：2026-09-05  
范围：会话状态、主锁定逻辑、授权租约、Windows 安全适配与桌面组合边界

## 1. 本轮实现

根目录现在是正式 Cargo workspace，技术验证程序继续隔离在 `spikes/slint-ui`，不会被误当作产品安全核心。

```text
crates/mmp-domain             ID、单调时间、操作、来源和锁定原因
crates/mmp-app                唯一会话状态机与授权租约管理器
crates/mmp-crypto             里程碑 2A 已加入实验密码学组合
crates/mmp-vault              里程碑 2B 已加入重包装和规范化项目包络
crates/mmp-platform-windows   CNG 随机、原子文件替换与系统安全事件监听
crates/mmp-test-vectors       里程碑 2A 已加入公开虚构冻结向量
desktop/mmp-desktop           正式非 UI 桌面组合根
```

在里程碑 1B 完成时，`mmp-crypto` 和 `mmp-vault` 曾刻意保持为空；当前里程碑已经加入实验密码学、Windows 原子替换、recovery 事务和正式非 UI 应用解锁入口。密码学部分见 [密码学与保险库格式原型](CRYPTO_PROTOTYPE.md)。

## 2. 会话安全不变量

- `VaultSession` 启动时只能是 `Locked`。
- 解锁需要 crate 私有的 `VerifiedUnlock` 能力；只有 `mmp-app::VaultApplicationService` 在外层容器、规范负载和完整审计链认证成功后能够创建它。
- 主密码只在解锁调用中借用，不保存在服务内；解锁后由同一服务持有零化根密钥上下文和唯一 `VaultSession`，UI 不能用布尔值声明“密码正确”。
- 任意锁定原因会同时撤销租约并释放已认证保险库上下文；会话 ID 生成失败或认证失败不会留下半解锁状态。
- 已解锁状态不能再次解锁，必须先明确锁定。
- 手动锁定、超时、系统锁屏、休眠、用户切换、退出或安全失败全部撤销所有租约。
- 重新解锁会产生新会话 ID；旧租约不会跨会话恢复。

## 3. 授权租约安全不变量

每个租约绑定：

- 不可预测租约 ID。
- 当前会话 ID。
- 唯一项目 ID。
- 明确允许的查看、复制或编辑操作。
- 主窗口或快速面板来源。
- 单调时钟创建时间与到期时间。
- 一次性或到期前可复用策略。

附加规则：

- 空操作、零时长、超出策略的时长、时间溢出、全零 ID 和重复活动 ID都被拒绝。
- 错项目和错操作不会消耗一次性租约；成功操作才会消费。
- 快速面板失焦只撤销快速面板来源租约，不影响主窗口合法租约。
- 项目修改或删除会撤销该项目的全部租约。
- 到期判断使用注入的单调时钟，不依赖可被用户调整的系统时间。

## 4. 二级保护的防降级边界

调用者不能自行传入“普通项目”布尔值。`LeaseRequest` 必须包含 `EntryAuthorizationTarget`，而该类型没有公开构造器；未来只能由 `mmp-app` 根据已解密的权威项目元数据创建。

公共普通租约入口对所有二级保护目标继续返回 `SecondaryVerificationRequired`。`VaultApplicationService` 只有在使用权威二级描述符派生 KEK、认证打开指定项目 DEK 后，才会创建与同一 entry ID 绑定的 crate 私有证明并调用保护租约入口；证明 ID 不匹配或把证明用于普通项目都会被拒绝。

保护租约对应的 DEK 保存在不可复制、调试输出隐藏的秘密容器中，并与租约 ID、项目 ID 和来源一起由应用服务持有。租约使用或桌面事件循环检查到期时，以及单次使用、快速面板失焦、项目修改/删除、会话锁定和安全事件发生时，权限记录与 DEK 会同步移除。桌面组合层已暴露按来源撤销、按项目撤销和到期清理入口；按租约打开当前密码时仍会重新校验会话、项目、允许操作和到期时间。

## 5. Windows 生产适配

- 会话与租约 ID 使用 Windows CNG `BCryptGenRandom` 和系统首选 CSPRNG；调用失败直接拒绝解锁或授权，不使用弱随机回退。
- 独立消息线程创建不可见、不可激活的顶层窗口，接收当前会话的 WTS 通知、休眠和系统结束消息。
- 锁屏映射为 `WorkstationLocked`；控制台/远程断开和注销映射为 `UserSwitch`；休眠映射为 `SystemSleep`；系统结束映射为 `ApplicationExit`。
- 恢复、会话解锁、连接和登录消息不恢复任何权限。
- 监听线程意外断开时，下一次事件轮询强制执行一次 `SecurityFailure` 锁定。
- Windows FFI 和 `unsafe` 只允许存在于 `mmp-platform-windows`；领域、应用和桌面组合 crate 均禁止 `unsafe`。

`desktop/mmp-desktop` 的 `DesktopSecurityRuntime` 同时持有生产 `VaultApplicationService` 和 Windows 监听器。它在启动时要求监听器已经成功注册，并把排队事件直接排入同时拥有状态机和根密钥的唯一服务。正式文件路径解锁会持有协作锁安全读取，并在 Argon2id 前后排空降权事件；监听器一旦失效，本运行时永久拒绝再次解锁。正式 Slint UI 已通过独立工作线程调用这个组合根；界面只能根据后端事件显示已解锁状态，不能自行签发权限。

实现与安全默认值的详细说明见 [Windows 安全适配](WINDOWS_SECURITY_ADAPTER.md)。

## 6. 测试结果

里程碑 1B 建立了 26 项常规测试基线：

- 领域操作集合与单调时间溢出：2 项。
- 会话、锁定与租约安全行为：19 项。
- Windows 消息映射、断连失败关闭和 CNG 冒烟测试：5 项。

密码学、规范化设置、项目/历史/recovery/保护变更事务、保存原型、正式解锁、二级授权、条件剪贴板、无操作锁定、密码生成器、有界恶意解析语料和认证 UI 视图边界加入后，整个 workspace 当前共有 99 项常规测试；新增测试详见 [密码学与保险库格式原型](CRYPTO_PROTOTYPE.md)与 [Windows 安全适配](WINDOWS_SECURITY_ADAPTER.md)。本节的 26 项数字保留为里程碑 1B 核心基线。

另有 2 项默认忽略、必须在真实交互式 Windows 会话中显式运行的原生集成测试：一项把合成的 WTS 锁屏消息送入真实隐藏窗口；另一项启动正式桌面组合根，验证错误主密码不解锁、正确主密码可从真实加密文件路径解锁，并再次锁定。两项都只使用公开虚构数据。

覆盖锁定状态拒绝、合法解锁、随机源失败、全零会话/租约 ID、所有锁定原因撤权、重复锁定、重新解锁后的旧租约、项目和操作绑定、到期与截止时间溢出、一次性消费、快速面板失焦、项目变更、非法租约参数、二级保护拒绝、重复 ID、Windows 消息降权和监听器失效。

运行：

```powershell
cargo fmt --all -- --check
cargo check --workspace --all-targets --locked
cargo test --workspace --all-targets --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
./scripts/check-forbidden-dependencies.ps1

# 只在交互式 Windows 会话中显式运行
cargo test --workspace --locked -- --ignored --nocapture
```

## 7. 当前明确限制

- 正式 UI 已验证主密码并保留认证后的根密钥上下文，也已接入项目创建/修改/密码学删除、名称搜索、限时查看、后端直接复制、密码无关审计摘要读取/搜索、需重新认证的密码历史查看/恢复/清理及 recovery 启动检测、检查与恢复。
- Argon2id、HKDF、AEAD、秘密容器和 v1 保险库格式均为实验实现，尚未经过独立密码学审查。
- CNG 已通过统一随机接口服务于会话/租约 ID、salt、nonce、密钥、原子临时文件名和本地密码生成器；生成器使用拒绝采样和安全洗牌。
- Slint UI 已连接正式组合根并定期调用统一事件循环维护入口；仍需完成系统事件到 UI 的人工验收和自动化替代测试台。
- 本里程碑仍然不得保存任何真实密码。
