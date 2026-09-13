# Windows 安全适配

状态：里程碑 1B 已实现，保存与条件剪贴板边界已扩展  
日期：2026-09-06  
范围：生产随机、原子文件替换、系统安全事件、条件剪贴板、FFI 边界和正式桌面组合

## 1. 已实现的边界

`mmp-platform-windows` 是 workspace 中唯一允许 Windows FFI 和 `unsafe` 的 crate。它向应用核心暴露类型化接口，不把窗口句柄、原始消息或指针交给 UI：

- `WindowsCngIdSource`：为会话 ID 和授权租约 ID 生成 128 位不透明随机值。
- `WindowsCngRandomSource`：为密钥、salt、nonce 和临时文件名填充任意受限长度的调用方缓冲区。
- `replace_encrypted_container_atomically`：只处理已认证密文的同目录刷新、回读与原子替换，不接触明文和密钥。
- `acquire_vault_save_lock`：以不可共享的同目录侧车句柄协调遵循协议的进程，从 revision 读取一直持有到 recovery 和当前文件替换结束。
- `read_existing_container_for_update`：只读取现有普通、非 reparse-point 文件并返回不可信密文字节，由桌面组合层负责完整认证。
- `WindowsSecurityEventMonitor`：在专用消息线程上接收当前用户会话的降权事件。
- `WindowsConditionalClipboard`：从零化秘密容器直接发布 UTF-16 文本，并在内容仍属于本次写入时执行限时或立即清理。
- `SecurityEventLockTarget`：领域层的最小接口，只允许平台请求 `LockReason`，不能请求解锁。
- `DesktopSecurityRuntime`：正式非 UI 组合根，持有唯一 `VaultSession`、条件剪贴板和监听器。

除剪贴板适配器的窄接口外，平台层不接触密码明文：容器认证仍由桌面组合层调用 `mmp-vault` 完成，文件适配只保存密文字节。剪贴板适配器借用 `SecretBytes` 进行一次 UTF-16 发布，控制器只保留随机所有权标记、随机 HMAC 密钥和键控指纹，不保留第二份明文。

## 2. 随机 ID

生产实现调用 `BCryptGenRandom(NULL, buffer, 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG)`。它只接受 Windows 系统首选 CSPRNG 的成功结果：

- 调用失败返回 `SourceUnavailable`。
- 解锁阶段的随机失败保持 `Locked`。
- 租约阶段的随机失败拒绝授权。
- 不回退到时间、进程 ID、伪随机标准库或固定值。
- 全零 ID 仍由状态机作为纵深防御拒绝。

同一个底层适配已通过 `CryptographicRandomSource` 服务于密钥、salt、nonce、临时文件名和密码生成器。生成器使用拒绝采样避免取模偏差，并用同一 CNG 随机源执行 Fisher–Yates 洗牌。

## 2.1 原子密文替换

保存入口要求绝对路径并解析父目录，拒绝现有 reparse-point 目标。候选容器在临时文件创建前由调用方认证；同目录临时文件以 CNG 随机名和 `create_new` 独占创建，写入后 `sync_all`、关闭、回读逐字节比较并再次认证，最后才调用 `MoveFileExW(REPLACE_EXISTING | WRITE_THROUGH)`。任一替换前失败都不改动现有目标，并尽力清理临时密文。测试已对替换前的五个阶段分别注入失败。

桌面组合层把这些原语组合为单一更新事务：持有 save-lock，结构化认证当前文件，检查预期 vault ID/revision，验证候选恰好高一个 revision，原子保留上一有效文件为 `.recovery`，再替换当前文件。新建入口明确拒绝覆盖现有目标，防止调用者绕开更新事务。恢复检查会认证当前与 recovery 的密码、vault ID 和根密钥；正式 UI 显式确认后，恢复内容作为当前 revision+1 提交，还原前当前文件成为新的 recovery。启动时检测固定 sidecar 并提示用户，主文件缺失时阻止误建新库。该协作锁不能阻止不遵循协议的同权限进程；目录句柄刷新和真实断电/磁盘写满实验仍未完成，因此还不能满足完整崩溃恢复门槛。

## 3. 系统事件监听

监听器创建一个 0×0、不可见、不可激活、工具窗口样式的顶层窗口。它不会出现在任务栏，也不接受用户输入。没有使用 message-only window，因为 Microsoft 文档明确指出后者不接收广播消息，而电源事件通过广播到达顶层窗口。

WTS 只注册当前会话。消息按以下规则映射：

| Windows 事件 | 应用锁定原因 | 权限变化 |
|---|---|---|
| 工作站锁定 | `WorkstationLocked` | 降权并撤销全部租约 |
| 控制台/远程断开、注销 | `UserSwitch` | 降权并撤销全部租约 |
| 系统休眠 | `SystemSleep` | 降权并撤销全部租约 |
| 系统结束会话 | `ApplicationExit` | 降权并撤销全部租约 |
| 恢复、工作站解锁、连接、登录 | 无 | 不自动恢复权限 |

专用线程只发送 `LockReason`。桌面事件循环调用 `poll_security_events`，把排队事件直接应用到唯一 `VaultApplicationService`，同时撤销 `VaultSession` 租约并释放根密钥上下文。如果通道异常断开，第一次轮询会额外执行一次 `SecurityFailure` 锁定；桌面组合根会永久记录监听器失效，此后拒绝再次解锁。

## 4. 条件剪贴板

复制命令只能使用绑定当前项目且允许 `Copy` 的租约。桌面组合层从已经认证的保险库设置读取 5–600 秒清理时间，解密当前密码后直接借给 `WindowsConditionalClipboard`，不把用于复制的密码放入 UI DTO。

Win32 写入流程如下：

1. 生成每次写入独立的 256 位 HMAC 密钥和 128 位所有权标记。
2. 计算域隔离 HMAC-SHA-256 内容指纹；控制器不保留明文。
3. 使用仍存活的隐藏安全事件窗口调用 `OpenClipboard`，再以 `GMEM_MOVEABLE` 内存发布 Windows 官方 `ExcludeClipboardContentFromMonitorProcessing`、注册的私有所有权标记和 `CF_UNICODETEXT`。排除标记请求阻止 Windows 剪贴板历史与跨设备云同步；任一格式失败均清空部分结果并拒绝复制。
4. 到期时先检查剪贴板序列号，再在同一次独占打开期间复查序列、标记和当前文本 HMAC。三者均匹配才调用 `EmptyClipboard`。
5. 任一项不同均视为用户或其他程序已经改变剪贴板，只丢弃本次清理状态，不删除现有内容。

含嵌入 NUL 的文本会被拒绝，因为 `CF_UNICODETEXT` 无法无歧义表示这类密码；无效 UTF-8 和超出安全范围的清理时间也会在打开剪贴板前拒绝。发布前由本进程持有的全局内存会在失败路径尽力覆盖后释放；一旦 `SetClipboardData` 成功，内存归 Windows 所有，项目不能承诺操作系统随后会物理覆盖该存储。

显式锁定、系统降权事件和运行时析构都会尝试立即条件清理。若其他程序暂时占用剪贴板，清理状态会保持为已到期，供后续事件循环重试。这个机制不能阻止其他同权限进程在清理前读取密码，也不能撤回已经读取的内容；Windows 历史/云排除标记同样不能约束第三方剪贴板监控器。

## 5. 启动和关闭策略

- `DesktopSecurityRuntime::start` 先建立 Windows 监听器，再创建生产应用服务；注册失败会返回错误，不允许桌面运行时以缺少系统降权事件的模式继续。
- 条件剪贴板复用监听器的有效隐藏窗口作为 Win32 所有者，并在字段析构顺序上先于该窗口释放。
- 运行时永远从 `Locked` 开始。
- `unlock_from_path` 持有保存协作锁读取密文，并在 Argon2id 前后各排空一次降权事件；期间发生安全事件会使解锁失败并释放刚取得的上下文。
- 监听器释放时先向隐藏窗口发送关闭消息，必要时再向消息线程发送退出消息，并等待线程结束。
- 应用退出仍应显式锁定并清理未来的秘密；析构仅用于资源回收，不被描述为可靠的秘密擦除机制。

## 6. 验证

常规测试覆盖消息映射、恢复/解锁不升权、类型化分发、监听通道断开、CNG 非零/不重复冒烟检查，以及剪贴板的到期、精确内容匹配、用户改写保护、忙碌重试和输入边界。剪贴板状态测试使用内存后端，不改动开发者的真实剪贴板。默认忽略的原生测试需要交互式 Windows 会话，并实际：

1. 注册 WTS 通知和隐藏顶层窗口。
2. 向真实窗口投递合成的 `WTS_SESSION_LOCK` 消息。
3. 验证应用收到 `WorkstationLocked`。
4. 验证正式组合根以单一锁定状态启动，错误主密码不能解锁，正确主密码可从真实加密文件路径解锁并再次清理锁定。

运行命令：

```powershell
cargo test --workspace --all-targets --locked
cargo test --workspace --locked -- --ignored --nocapture
```

## 7. 官方依据

- [BCryptGenRandom](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptgenrandom)
- [Microsoft Cryptographic Recommendations](https://learn.microsoft.com/en-us/security/engineering/cryptographic-recommendations)
- [WTSRegisterSessionNotification](https://learn.microsoft.com/en-us/windows/win32/api/wtsapi32/nf-wtsapi32-wtsregistersessionnotification)
- [WM_WTSSESSION_CHANGE](https://learn.microsoft.com/en-us/windows/win32/termserv/wm-wtssession-change)
- [WM_POWERBROADCAST](https://learn.microsoft.com/en-us/windows/win32/power/wm-powerbroadcast)
- [Window Features（message-only window 的广播限制）](https://learn.microsoft.com/en-us/windows/win32/winmsg/window-features)
- [GetMessageW](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getmessagew)
- [MoveFileExW](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-movefileexw)
- [OpenClipboard](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-openclipboard)
- [EmptyClipboard](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-emptyclipboard)
- [SetClipboardData](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-setclipboarddata)
- [GetClipboardSequenceNumber](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getclipboardsequencenumber)
- [Clipboard Formats：Cloud Clipboard and Clipboard History Formats](https://learn.microsoft.com/en-us/windows/win32/dataxchg/clipboard-formats#cloud-clipboard-and-clipboard-history-formats)
- [Rust OpenOptions::create_new](https://doc.rust-lang.org/std/fs/struct.OpenOptions.html)
- [Rust File::sync_all](https://doc.rust-lang.org/std/fs/struct.File.html)

## 8. 尚未覆盖

- 自动空闲超时计时器；正式 UI 当前只实现固定 10 秒的单项目明文清理。
- Windows 快速用户切换、远程桌面、休眠/恢复的跨设备人工测试矩阵。
- 真实跨应用剪贴板写入/改写/超时的隔离测试台。
- 窗口捕获提示、托盘和悬浮球正式平台适配。
- UI 自动化验证“收到系统事件后立即隐藏所有明文”；代码路径已由统一事件循环清空，但尚未做端到端窗口自动化。

在这些项目与加密核心完成前，本实现仍不得用于保存真实密码。
