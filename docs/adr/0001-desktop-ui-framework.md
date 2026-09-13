# ADR-0001：桌面 UI 框架选择

状态：Accepted for MVP development（发布仍受许可证选择与归属履行门禁约束）  
日期：2026-09-04

## 背景

CipherNest 是严格离线的 Windows 密码保险库，需要：

- 主窗口、系统托盘、可关闭的置顶悬浮球和按需快速面板。
- 中文输入法、键盘导航、多显示器和 DPI 支持。
- 明确的 UI/安全核心边界。
- 不加载远程页面或资源，不包含联网业务功能。
- 尽量减少密码明文经过垃圾回收运行时和通用 IPC 的范围。
- 未来公开源代码并建立可审查构建流程。

## 候选方案

### A. Rust + Slint

优点：

- Rust 业务逻辑与声明式原生 UI 直接集成，不需要浏览器 WebView。
- 没有前端 `fetch`、DOM、JavaScript 依赖和 WebView IPC 信任边界，严格离线更容易静态说明。
- 官方支持 Windows 10/11；窗口具有 `always-on-top` 属性。
- 当前 Rust 包默认功能中包含 accessibility 和 system-tray 支持。
- UI 与核心可以保持在同一语言和同一类型系统内。

风险：

- 桌面生态和长期成熟度不如 Qt，Web UI 人才和组件不能直接复用。
- Windows 锁屏、内容保护和部分窗口行为仍需直接调用 Windows API。
- 许可证需要明确选择 GPLv3、Royalty-Free 或商业路径；Royalty-Free 路径要求归属展示。
- 仍需验证中文输入、辅助功能、密码控件和 GUI 内部字符串复制行为。

### B. Tauri 2 + Rust + TypeScript

优点：

- 前端开发效率高，现代组件和测试工具丰富。
- Rust 后端、窗口、托盘、置顶和 capability 模型能够满足主要功能。
- MIT/Apache-2.0 许可清晰。
- 主窗口、悬浮球和快速面板开发成本较低。

风险：

- 使用系统 WebView，存在 HTML/JavaScript、CSP、导航和 IPC 攻击面。
- 显示密码时明文会进入 JavaScript/WebView 管理的字符串，难以验证及时清理。
- WebView 自身具有网络栈，需要 CSP、禁止远程来源和动态网络测试共同约束。
- 需要持续跟进 Tauri 和系统 WebView 安全更新。

### C. Qt 6 + C++/QML

优点：

- Windows 桌面、多窗口、托盘、输入法、DPI 和可访问性生态成熟。
- 能够实现完全不使用浏览器的界面。

风险：

- 与 Rust 安全核心集成需要 FFI 或改用 C++ 实现大量核心逻辑，增加复杂度。
- 部署体积、构建系统和许可证履行成本较高。
- 项目团队需要同时维护 C++、QML 和 Rust/FFI 边界。

## 初步比较

| 标准 | Slint | Tauri | Qt |
|---|---:|---:|---:|
| 无 WebView / JS | 优 | 弱 | 优 |
| Rust 直接集成 | 优 | 优 | 弱 |
| 严格离线可验证性 | 优 | 中 | 优 |
| Web UI 开发效率 | 中 | 优 | 中 |
| Windows 桌面成熟度 | 中 | 中 | 优 |
| 悬浮球、快速面板和托盘 | 可行，已初验 | 可行 | 成熟 |
| 许可证简单度 | 中 | 优 | 中 |
| 最小攻击面潜力 | 优 | 中 | 中 |

## 决策

Windows MVP 采用 **Rust + Slint**。Tauri 保留为重大阻塞时的回退方案，Qt 暂不进入 MVP。

开发决策基于同一套无秘密原型验证：

- 主窗口、置顶悬浮球与快速面板。
- 系统托盘。
- 失焦事件和授权撤销。
- 中文输入法和密码框。
- Windows 锁屏、休眠和用户切换。
- 多显示器和不同 DPI。
- 常规屏幕捕获保护提示。
- 安装包体积、内存、依赖图和无网络测试。

若 Slint 在关键可访问性、中文输入、悬浮球/快速面板或稳定性验证中失败，则重新评估 Tauri，并强制执行最小 capability、无远程内容、严格 CSP、后端直接剪贴板和发布期 WebView 安全检查。

## 影响

- 加密、文件和状态机必须独立于具体 UI，以保留回退能力。
- 正式 UI 可以进入 workspace，但在许可证路径、归属方式和发布依赖清单确认前不得发布二进制。
- UI 技术验证不得接入真实保险库或真实密码。
- 许可证选择必须与 UI 框架决策同时完成。

## 当前验证进度

Slint 1.17.1 已完成 Windows 原型编译、运行和核心人工验证，详见 [Slint UI 技术验证报告](../spikes/SLINT_UI_SPIKE.md)。正式 `mmp-ui` 骨架已经进入 workspace。上游 Winit 后端的 URL 启动依赖由仓库内固定补丁移除，所有 URL 打开请求失败关闭。多显示器/DPI、键盘可访问性、会话事件 UI 联动以及 GPLv3 或 Royalty-Free 归属路径仍是发布前门禁，不再阻塞 MVP 开发。

## 参考资料

- [Slint Desktop 支持](https://docs.slint.dev/latest/docs/slint/guide/platforms/desktop/)
- [Slint Window / always-on-top](https://docs.slint.dev/latest/docs/slint/reference/window/window/)
- [Slint 许可证](https://github.com/slint-ui/slint/blob/master/LICENSE.md)
- [Tauri 安全模型](https://v2.tauri.app/security/)
- [Tauri Capabilities](https://v2.tauri.app/reference/acl/capability/)
- [Tauri Window API](https://v2.tauri.app/reference/javascript/api/namespacewindow/)
- [Tauri 许可证](https://github.com/tauri-apps/tauri)
- [Qt Windows 支持](https://doc.qt.io/qt-6/windows.html)
- [Qt 许可证](https://doc.qt.io/qt-6/licensing.html)
