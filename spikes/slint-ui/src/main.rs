#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

use i_slint_backend_winit::WinitWindowAccessor;
use slint::{CloseRequestResponse, ComponentHandle, PhysicalPosition, SharedString, TimerMode};

slint::slint! {
    import { Button, HorizontalBox, LineEdit, VerticalBox } from "std-widgets.slint";

    export component MainWindow inherits Window {
        title: "CipherNest — Slint 安全界面验证";
        preferred-width: 760px;
        preferred-height: 520px;
        min-width: 620px;
        min-height: 420px;
        background: #151820;

        in property <bool> locked: true;
        in property <bool> ball-visible: true;
        in property <bool> panel-visible: false;
        in property <string> status-text: "仅使用公开假数据，不接入真实保险库";

        callback toggle-lock();
        callback show-ball();
        callback hide-ball();
        callback show-panel();

        VerticalBox {
            padding: 24px;
            spacing: 16px;

            Text {
                text: "CipherNest";
                color: #f3f6fa;
                font-size: 28px;
                font-weight: 700;
            }

            Text {
                text: root.locked ? "保险库状态：已锁定" : "保险库状态：已解锁（演示状态）";
                color: root.locked ? #ffb86b : #72d5a3;
                font-size: 18px;
            }

            HorizontalBox {
                spacing: 10px;
                Button {
                    text: root.locked ? "演示解锁" : "立即锁定";
                    clicked => { root.toggle-lock(); }
                }
                Button {
                    text: root.ball-visible ? "隐藏悬浮球" : "显示悬浮球";
                    clicked => {
                        if root.ball-visible {
                            root.hide-ball();
                        } else {
                            root.show-ball();
                        }
                    }
                }
                Button {
                    text: root.panel-visible ? "快速面板已打开" : "打开快速面板";
                    enabled: !root.panel-visible;
                    clicked => { root.show-panel(); }
                }
            }

            Rectangle {
                height: 1px;
                background: #343a46;
            }

            if root.locked : VerticalBox {
                spacing: 10px;
                Text {
                    text: "锁定状态下，主窗口、悬浮球和快速面板都不会显示项目名称。";
                    color: #c4cad3;
                    wrap: word-wrap;
                }
                LineEdit {
                    input-type: password;
                    placeholder-text: "原型不验证此输入；点击“演示解锁”即可";
                }
            }

            if !root.locked : VerticalBox {
                spacing: 12px;
                Text {
                    text: "演示档案";
                    color: #f3f6fa;
                    font-size: 20px;
                    font-weight: 600;
                }
                Rectangle {
                    height: 64px;
                    border-radius: 8px;
                    background: #20242c;
                    HorizontalBox {
                        padding: 14px;
                        Text { text: "GitHub 演示账号"; color: #f3f6fa; }
                        Text { text: "••••••••••"; color: #9fa8b7; horizontal-alignment: right; }
                    }
                }
                Rectangle {
                    height: 64px;
                    border-radius: 8px;
                    background: #20242c;
                    HorizontalBox {
                        padding: 14px;
                        Text { text: "银行演示账号（二级保护）"; color: #f3f6fa; }
                        Text { text: "锁定  ••••••••••"; color: #ffcf70; horizontal-alignment: right; }
                    }
                }
            }

            Rectangle { vertical-stretch: 1; background: transparent; }

            Text {
                text: root.status-text;
                color: #8d97a8;
                font-size: 13px;
                wrap: word-wrap;
            }
        }
    }

    export component FloatingBall inherits Window {
        title: "CipherNest 悬浮球";
        always-on-top: true;
        no-frame: true;
        preferred-width: 56px;
        preferred-height: 56px;
        min-width: 56px;
        min-height: 56px;
        max-width: 56px;
        max-height: 56px;
        background: transparent;

        in property <bool> locked: true;
        in property <bool> panel-visible: false;
        in-out property <bool> drag-started: false;

        callback toggle-panel();
        callback drag-window();

        Rectangle {
            x: 2px;
            y: 2px;
            width: 52px;
            height: 52px;
            border-radius: 26px;
            background: touch.pressed ? #39445d : touch.has-hover ? #354057 : #252c3c;
            border-width: 2px;
            border-color: root.panel-visible ? #70d7a5 : root.locked ? #e8ae62 : #5faee8;
            opacity: touch.has-hover || touch.pressed ? 0.98 : 0.72;

            Text {
                text: "M";
                color: #eaf2fb;
                font-size: 20px;
                font-weight: 800;
                horizontal-alignment: center;
                vertical-alignment: center;
            }

            Rectangle {
                x: 36px;
                y: 36px;
                width: 10px;
                height: 10px;
                border-radius: 5px;
                border-width: 1px;
                border-color: #18202c;
                background: root.locked ? #e8ae62 : #70d7a5;
            }

            touch := TouchArea {
                mouse-cursor: pointer;
                pointer-event(event) => {
                    if event.kind == PointerEventKind.down {
                        root.drag-started = false;
                    }
                }
                moved => {
                    if !root.drag-started &&
                        (touch.mouse-x > touch.pressed-x + 4px ||
                         touch.mouse-x + 4px < touch.pressed-x ||
                         touch.mouse-y > touch.pressed-y + 4px ||
                         touch.mouse-y + 4px < touch.pressed-y) {
                        root.drag-started = true;
                        root.drag-window();
                    }
                }
                clicked => {
                    if !root.drag-started {
                        root.toggle-panel();
                    }
                }
            }
        }
    }

    export component QuickPanel inherits Window {
        title: "CipherNest 快速查找";
        always-on-top: true;
        preferred-width: 420px;
        preferred-height: 420px;
        min-width: 360px;
        min-height: 300px;
        background: #171b23;

        in property <bool> locked: true;
        in-out property <string> query: "";
        in property <bool> result-found: false;
        in property <string> result-name: "";
        in property <bool> result-protected: false;
        in-out property <bool> secret-visible: false;
        in property <string> demo-secret: "";
        in-out property <bool> secondary-prompt-visible: false;
        in-out property <string> secondary-input: "";
        in-out property <bool> editing: false;
        in-out property <string> draft-password: "";
        in property <string> status-text: "输入名称搜索公开假档案";

        callback request-unlock();
        callback search(string);
        callback reveal(string);
        callback submit-secondary(string, string);
        callback copy(string);
        callback save-draft(string, string);
        FocusScope {
            width: 100%;
            height: 100%;

            VerticalBox {
                padding: 16px;
                spacing: 10px;

                Text {
                    text: root.locked ? "快速查找 · 已锁定" : "快速查找";
                    color: #f3f6fa;
                    font-size: 20px;
                    font-weight: 700;
                }

                if root.locked : VerticalBox {
                    spacing: 12px;
                    Text {
                        text: "保险库锁定时不显示项目名称和搜索历史。";
                        color: #b6bfcc;
                        wrap: word-wrap;
                    }
                    Button {
                        text: "演示解锁";
                        clicked => { root.request-unlock(); }
                    }
                }

                if !root.locked : VerticalBox {
                    spacing: 10px;
                    search-input := LineEdit {
                        placeholder-text: "尝试输入 GitHub 或 银行";
                        text <=> root.query;
                        edited(value) => { root.search(value); }
                    }

                    if root.result-found : Rectangle {
                        border-radius: 10px;
                        background: #222731;
                        min-height: 104px;

                        VerticalBox {
                            padding: 12px;
                            spacing: 8px;

                            HorizontalBox {
                                Text {
                                    text: root.result-name;
                                    color: #f3f6fa;
                                    font-weight: 600;
                                }
                                Text {
                                    text: root.result-protected ? "二级保护" : "普通项目";
                                    color: root.result-protected ? #ffcf70 : #72d5a3;
                                    horizontal-alignment: right;
                                }
                            }

                            Text {
                                text: root.secret-visible ? root.demo-secret : "••••••••••";
                                color: root.secret-visible ? #ffffff : #9fa8b7;
                                font-family: "Consolas";
                            }

                            HorizontalBox {
                                spacing: 8px;
                                Button {
                                    text: root.secret-visible ? "隐藏" : "查看";
                                    clicked => {
                                        if root.secret-visible {
                                            root.secret-visible = false;
                                        } else if root.result-protected {
                                            root.secondary-prompt-visible = true;
                                        } else {
                                            root.reveal(root.result-name);
                                        }
                                    }
                                }
                                Button {
                                    text: "复制";
                                    clicked => {
                                        if root.result-protected && !root.secret-visible {
                                            root.secondary-prompt-visible = true;
                                        } else {
                                            root.copy(root.result-name);
                                        }
                                    }
                                }
                                Button {
                                    text: root.editing ? "取消修改" : "快速修改";
                                    clicked => {
                                        root.editing = !root.editing;
                                        root.draft-password = "";
                                    }
                                }
                            }
                        }
                    }

                    if !root.result-found && root.query != "" : Text {
                        text: "未找到演示档案";
                        color: #c4cad3;
                    }

                    if root.secondary-prompt-visible : Rectangle {
                        border-radius: 10px;
                        background: #30281d;
                        min-height: 132px;
                        VerticalBox {
                            padding: 12px;
                            spacing: 8px;
                            Text { text: "此演示项目需要二级密码"; color: #ffcf70; }
                            Text { text: "提示：输入 demo"; color: #d6c49e; }
                            LineEdit {
                                input-type: password;
                                placeholder-text: "二级密码（仅演示）";
                                text <=> root.secondary-input;
                            }
                            HorizontalBox {
                                Button {
                                    text: "验证";
                                    clicked => { root.submit-secondary(root.result-name, root.secondary-input); }
                                }
                                Button {
                                    text: "取消";
                                    clicked => {
                                        root.secondary-prompt-visible = false;
                                        root.secondary-input = "";
                                    }
                                }
                            }
                        }
                    }

                    if root.editing : Rectangle {
                        border-radius: 10px;
                        background: #1e2930;
                        min-height: 114px;
                        VerticalBox {
                            padding: 12px;
                            spacing: 8px;
                            Text { text: "快速修改草稿（不会写文件）"; color: #a9d8e8; }
                            LineEdit {
                                input-type: password;
                                placeholder-text: "输入公开假密码";
                                text <=> root.draft-password;
                            }
                            Button {
                                text: "保存演示草稿";
                                clicked => { root.save-draft(root.result-name, root.draft-password); }
                            }
                        }
                    }
                }

                Rectangle { vertical-stretch: 1; background: transparent; }

                Text {
                    text: root.status-text;
                    color: #8994a5;
                    font-size: 12px;
                    wrap: word-wrap;
                }
            }
        }
    }

    export component AppTray inherits SystemTrayIcon {
        icon: @image-url("tray.svg");
        tooltip: "CipherNest UI 验证";

        callback show-main();
        callback show-ball();
        callback show-panel();
        callback lock-vault();
        callback quit-app();

        Menu {
            MenuItem {
                title: "显示主窗口";
                activated => { root.show-main(); }
            }
            MenuItem {
                title: "显示悬浮球";
                activated => { root.show-ball(); }
            }
            MenuItem {
                title: "打开快速面板";
                activated => { root.show-panel(); }
            }
            MenuItem {
                title: "锁定保险库";
                activated => { root.lock-vault(); }
            }
            MenuItem {
                title: "退出验证程序";
                activated => { root.quit-app(); }
            }
        }
    }
}

#[derive(Debug)]
struct DemoState {
    locked: bool,
    ball_visible: bool,
    panel_visible: bool,
}

impl Default for DemoState {
    fn default() -> Self {
        Self {
            locked: true,
            ball_visible: true,
            panel_visible: false,
        }
    }
}

fn sync_state(
    state: &Rc<RefCell<DemoState>>,
    main: &slint::Weak<MainWindow>,
    ball: &slint::Weak<FloatingBall>,
    panel: &slint::Weak<QuickPanel>,
) {
    let state = state.borrow();

    if let Some(main) = main.upgrade() {
        main.set_locked(state.locked);
        main.set_ball_visible(state.ball_visible);
        main.set_panel_visible(state.panel_visible);
    }

    if let Some(ball) = ball.upgrade() {
        ball.set_locked(state.locked);
        ball.set_panel_visible(state.panel_visible);
    }

    if let Some(panel) = panel.upgrade() {
        panel.set_locked(state.locked);
        if state.locked {
            panel.set_query(SharedString::new());
            panel.set_result_found(false);
            panel.set_result_name(SharedString::new());
            panel.set_secret_visible(false);
            panel.set_demo_secret(SharedString::new());
            panel.set_secondary_prompt_visible(false);
            panel.set_secondary_input(SharedString::new());
            panel.set_editing(false);
            panel.set_draft_password(SharedString::new());
            panel.set_status_text("已锁定：演示搜索状态已经清理".into());
        }
    }
}

fn set_demo_search_result(window: &QuickPanel, query: &str) {
    let normalized = query.trim().to_lowercase();
    let result = if normalized.contains("github") || normalized.contains("代码") {
        Some(("GitHub 演示账号", false))
    } else if normalized.contains("银行") || normalized.contains("bank") {
        Some(("银行演示账号", true))
    } else if normalized.contains("邮箱") || normalized.contains("mail") {
        Some(("邮箱演示账号", false))
    } else {
        None
    };

    window.set_secret_visible(false);
    window.set_demo_secret(SharedString::new());
    window.set_secondary_prompt_visible(false);
    window.set_secondary_input(SharedString::new());
    window.set_editing(false);
    window.set_draft_password(SharedString::new());

    if let Some((name, protected)) = result {
        window.set_result_found(true);
        window.set_result_name(name.into());
        window.set_result_protected(protected);
        window.set_status_text("找到公开假档案；尚未解密任何真实数据".into());
    } else {
        window.set_result_found(false);
        window.set_result_name(SharedString::new());
        window.set_result_protected(false);
        window.set_status_text("没有匹配的演示档案".into());
    }
}

#[cfg(target_os = "windows")]
fn is_foreground_window(window: &slint::Window) -> bool {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows_sys::Win32::UI::WindowsAndMessaging::GetForegroundWindow;

    let window_handle = window.window_handle();
    let Ok(borrowed_handle) = window_handle.window_handle() else {
        return false;
    };
    let RawWindowHandle::Win32(win32_handle) = borrowed_handle.as_raw() else {
        return false;
    };

    // SAFETY: GetForegroundWindow takes no pointers and only returns the current foreground HWND.
    let foreground = unsafe { GetForegroundWindow() };
    foreground as isize == win32_handle.hwnd.get()
}

#[cfg(not(target_os = "windows"))]
fn is_foreground_window(_window: &slint::Window) -> bool {
    false
}

fn clear_panel_sensitive_state(window: &QuickPanel, reason: &str) {
    window.set_secret_visible(false);
    window.set_demo_secret(SharedString::new());
    window.set_secondary_prompt_visible(false);
    window.set_secondary_input(SharedString::new());
    window.set_editing(false);
    window.set_draft_password(SharedString::new());
    window.set_status_text(reason.into());
}

fn position_quick_panel_near_ball(ball: &FloatingBall, panel: &QuickPanel) {
    let ball_position = ball.window().position();
    let scale = ball.window().scale_factor();
    let ball_size = (56.0 * scale) as i32;
    let panel_width = (420.0 * scale) as i32;
    let panel_height = (420.0 * scale) as i32;
    let gap = (10.0 * scale) as i32;
    let margin = (8.0 * scale) as i32;

    let monitor_bounds = ball.window().with_winit_window(|window| {
        window.current_monitor().map(|monitor| {
            let position = monitor.position();
            let size = monitor.size();
            (
                position.x,
                position.y,
                size.width as i32,
                size.height as i32,
            )
        })
    });

    let (x, y) =
        if let Some(Some((monitor_x, monitor_y, monitor_width, monitor_height))) = monitor_bounds {
            let min_x = monitor_x + margin;
            let min_y = monitor_y + margin;
            let max_x = monitor_x + monitor_width - panel_width - margin;
            let max_y = monitor_y + monitor_height - panel_height - margin;
            let right_x = ball_position.x + ball_size + gap;
            let left_x = ball_position.x - panel_width - gap;
            let x = if right_x <= max_x { right_x } else { left_x };
            (
                x.clamp(min_x, max_x.max(min_x)),
                ball_position.y.clamp(min_y, max_y.max(min_y)),
            )
        } else {
            (ball_position.x + ball_size + gap, ball_position.y)
        };

    panel.window().set_position(PhysicalPosition::new(x, y));
}

fn open_quick_panel(
    state: &Rc<RefCell<DemoState>>,
    main: &slint::Weak<MainWindow>,
    ball: &slint::Weak<FloatingBall>,
    panel: &slint::Weak<QuickPanel>,
    panel_was_foreground: &Rc<Cell<bool>>,
) {
    {
        let mut state = state.borrow_mut();
        state.ball_visible = true;
        state.panel_visible = true;
    }
    panel_was_foreground.set(false);

    if let Some(ball_window) = ball.upgrade() {
        let _ = ball_window.show();
        if let Some(panel_window) = panel.upgrade() {
            position_quick_panel_near_ball(&ball_window, &panel_window);
            let _ = panel_window.show();
        }
    }

    sync_state(state, main, ball, panel);
}

fn close_quick_panel(
    state: &Rc<RefCell<DemoState>>,
    main: &slint::Weak<MainWindow>,
    ball: &slint::Weak<FloatingBall>,
    panel: &slint::Weak<QuickPanel>,
    reason: &str,
) {
    state.borrow_mut().panel_visible = false;
    if let Some(panel_window) = panel.upgrade() {
        clear_panel_sensitive_state(&panel_window, reason);
        panel_window.set_query(SharedString::new());
        panel_window.set_result_found(false);
        panel_window.set_result_name(SharedString::new());
        let _ = panel_window.hide();
    }
    sync_state(state, main, ball, panel);
}

fn main() -> Result<(), slint::PlatformError> {
    let main_window = MainWindow::new()?;
    let floating_ball = FloatingBall::new()?;
    let quick_panel = QuickPanel::new()?;
    let tray = AppTray::new()?;

    let state = Rc::new(RefCell::new(DemoState::default()));
    let panel_was_foreground = Rc::new(Cell::new(false));
    let main_weak = main_window.as_weak();
    let ball_weak = floating_ball.as_weak();
    let panel_weak = quick_panel.as_weak();

    sync_state(&state, &main_weak, &ball_weak, &panel_weak);

    {
        let state = state.clone();
        let main_weak = main_weak.clone();
        let ball_weak = ball_weak.clone();
        let panel_weak = panel_weak.clone();
        main_window.on_toggle_lock(move || {
            let was_locked = state.borrow().locked;
            state.borrow_mut().locked = !was_locked;
            sync_state(&state, &main_weak, &ball_weak, &panel_weak);
        });
    }

    {
        let state = state.clone();
        let main_weak = main_weak.clone();
        let ball_weak = ball_weak.clone();
        let panel_weak = panel_weak.clone();
        main_window.on_show_ball(move || {
            state.borrow_mut().ball_visible = true;
            if let Some(window) = ball_weak.upgrade() {
                let _ = window.show();
            }
            sync_state(&state, &main_weak, &ball_weak, &panel_weak);
        });
    }

    {
        let state = state.clone();
        let main_weak = main_weak.clone();
        let ball_weak = ball_weak.clone();
        let panel_weak = panel_weak.clone();
        main_window.on_hide_ball(move || {
            {
                let mut state = state.borrow_mut();
                state.ball_visible = false;
                state.panel_visible = false;
            }
            if let Some(window) = ball_weak.upgrade() {
                let _ = window.hide();
            }
            if let Some(window) = panel_weak.upgrade() {
                clear_panel_sensitive_state(&window, "悬浮球已关闭：快速面板状态已清理");
                window.set_query(SharedString::new());
                window.set_result_found(false);
                window.set_result_name(SharedString::new());
                let _ = window.hide();
            }
            sync_state(&state, &main_weak, &ball_weak, &panel_weak);
        });
    }

    {
        let state = state.clone();
        let main_weak = main_weak.clone();
        let ball_weak = ball_weak.clone();
        let panel_weak = panel_weak.clone();
        let panel_was_foreground = panel_was_foreground.clone();
        main_window.on_show_panel(move || {
            open_quick_panel(
                &state,
                &main_weak,
                &ball_weak,
                &panel_weak,
                &panel_was_foreground,
            );
        });
    }

    {
        let state = state.clone();
        let main_weak = main_weak.clone();
        let ball_weak = ball_weak.clone();
        let panel_weak = panel_weak.clone();
        quick_panel.on_request_unlock(move || {
            state.borrow_mut().locked = false;
            sync_state(&state, &main_weak, &ball_weak, &panel_weak);
        });
    }

    {
        let panel_weak = panel_weak.clone();
        quick_panel.on_search(move |query| {
            if let Some(window) = panel_weak.upgrade() {
                set_demo_search_result(&window, query.as_str());
            }
        });
    }

    {
        let panel_weak = panel_weak.clone();
        quick_panel.on_reveal(move |_entry_name| {
            if let Some(window) = panel_weak.upgrade() {
                window.set_demo_secret("DEMO-ONLY-NOT-A-REAL-PASSWORD".into());
                window.set_secret_visible(true);
                window.set_status_text("演示秘密已显示；切换焦点应立即隐藏".into());
            }
        });
    }

    {
        let panel_weak = panel_weak.clone();
        quick_panel.on_submit_secondary(move |_entry_name, secondary| {
            if let Some(window) = panel_weak.upgrade() {
                window.set_secondary_input(SharedString::new());
                if secondary.as_str() == "demo" {
                    window.set_secondary_prompt_visible(false);
                    window.set_demo_secret("DEMO-PROTECTED-NOT-A-REAL-PASSWORD".into());
                    window.set_secret_visible(true);
                    window.set_status_text("假二级验证通过；没有使用真实加密".into());
                } else {
                    window.set_secret_visible(false);
                    window.set_demo_secret(SharedString::new());
                    window.set_status_text("假二级密码错误；本原型正确答案为 demo".into());
                }
            }
        });
    }

    {
        let panel_weak = panel_weak.clone();
        quick_panel.on_copy(move |_entry_name| {
            if let Some(window) = panel_weak.upgrade() {
                window.set_status_text("复制请求已由 Rust 后端接收；原型不会写系统剪贴板".into());
            }
        });
    }

    {
        let panel_weak = panel_weak.clone();
        quick_panel.on_save_draft(move |_entry_name, draft| {
            if let Some(window) = panel_weak.upgrade() {
                window.set_draft_password(SharedString::new());
                window.set_editing(false);
                if draft.is_empty() {
                    window.set_status_text("空草稿未保存；原档案保持不变".into());
                } else {
                    window.set_status_text("假草稿已提交给 Rust；原型不会写入文件".into());
                }
            }
        });
    }

    {
        let state = state.clone();
        let main_weak = main_weak.clone();
        let ball_weak = ball_weak.clone();
        let panel_weak = panel_weak.clone();
        let panel_was_foreground = panel_was_foreground.clone();
        floating_ball.on_drag_window(move || {
            if state.borrow().panel_visible {
                close_quick_panel(
                    &state,
                    &main_weak,
                    &ball_weak,
                    &panel_weak,
                    "悬浮球开始移动：快速面板与临时状态已收起",
                );
                panel_was_foreground.set(false);
            }
            if let Some(window) = ball_weak.upgrade() {
                let _ = window
                    .window()
                    .with_winit_window(|winit_window| winit_window.drag_window());
            }
        });
    }

    {
        let state = state.clone();
        let main_weak = main_weak.clone();
        let ball_weak = ball_weak.clone();
        let panel_weak = panel_weak.clone();
        let panel_was_foreground = panel_was_foreground.clone();
        floating_ball.on_toggle_panel(move || {
            if state.borrow().panel_visible {
                close_quick_panel(
                    &state,
                    &main_weak,
                    &ball_weak,
                    &panel_weak,
                    "用户收起快速面板：临时状态已清理",
                );
                panel_was_foreground.set(false);
            } else {
                open_quick_panel(
                    &state,
                    &main_weak,
                    &ball_weak,
                    &panel_weak,
                    &panel_was_foreground,
                );
            }
        });
    }

    {
        let main_weak = main_weak.clone();
        tray.on_show_main(move || {
            if let Some(window) = main_weak.upgrade() {
                let _ = window.show();
            }
        });
    }

    {
        let state = state.clone();
        let main_weak = main_weak.clone();
        let ball_weak = ball_weak.clone();
        let panel_weak = panel_weak.clone();
        tray.on_show_ball(move || {
            state.borrow_mut().ball_visible = true;
            if let Some(window) = ball_weak.upgrade() {
                let _ = window.show();
            }
            sync_state(&state, &main_weak, &ball_weak, &panel_weak);
        });
    }

    {
        let state = state.clone();
        let main_weak = main_weak.clone();
        let ball_weak = ball_weak.clone();
        let panel_weak = panel_weak.clone();
        let panel_was_foreground = panel_was_foreground.clone();
        tray.on_show_panel(move || {
            open_quick_panel(
                &state,
                &main_weak,
                &ball_weak,
                &panel_weak,
                &panel_was_foreground,
            );
        });
    }

    {
        let state = state.clone();
        let main_weak = main_weak.clone();
        let ball_weak = ball_weak.clone();
        let panel_weak = panel_weak.clone();
        tray.on_lock_vault(move || {
            state.borrow_mut().locked = true;
            sync_state(&state, &main_weak, &ball_weak, &panel_weak);
        });
    }

    tray.on_quit_app(|| {
        let _ = slint::quit_event_loop();
    });

    {
        let state = state.clone();
        let main_weak = main_weak.clone();
        let ball_weak = ball_weak.clone();
        let panel_weak = panel_weak.clone();
        quick_panel.window().on_close_requested(move || {
            state.borrow_mut().panel_visible = false;
            if let Some(panel) = panel_weak.upgrade() {
                clear_panel_sensitive_state(&panel, "快速面板已关闭：临时状态已清理");
                panel.set_query(SharedString::new());
                panel.set_result_found(false);
                panel.set_result_name(SharedString::new());
            }
            sync_state(&state, &main_weak, &ball_weak, &panel_weak);
            CloseRequestResponse::HideWindow
        });
    }

    main_window
        .window()
        .on_close_requested(|| CloseRequestResponse::HideWindow);

    main_window.show()?;
    floating_ball.show()?;
    tray.show()?;

    let initial_ball_position = slint::Timer::default();
    {
        let ball_weak = ball_weak.clone();
        initial_ball_position.start(
            TimerMode::SingleShot,
            Duration::from_millis(250),
            move || {
                let Some(ball) = ball_weak.upgrade() else {
                    return;
                };
                let position = ball.window().with_winit_window(|window| {
                    window.current_monitor().map(|monitor| {
                        let monitor_position = monitor.position();
                        let monitor_size = monitor.size();
                        PhysicalPosition::new(
                            monitor_position.x + monitor_size.width as i32 - 80,
                            monitor_position.y + 160,
                        )
                    })
                });
                if let Some(Some(position)) = position {
                    ball.window().set_position(position);
                }
            },
        );
    }

    let focus_guard = slint::Timer::default();
    {
        let state = state.clone();
        let main_weak = main_weak.clone();
        let ball_weak = ball_weak.clone();
        let panel_weak = panel_weak.clone();
        let panel_was_foreground = panel_was_foreground.clone();
        focus_guard.start(TimerMode::Repeated, Duration::from_millis(100), move || {
            if !state.borrow().panel_visible {
                panel_was_foreground.set(false);
                return;
            }
            let Some(panel) = panel_weak.upgrade() else {
                return;
            };

            if is_foreground_window(panel.window()) {
                panel_was_foreground.set(true);
            } else if ball_weak
                .upgrade()
                .is_some_and(|ball| is_foreground_window(ball.window()))
            {
                // Clicking the ball transfers foreground before its click callback runs.
                // Let that callback decide whether the panel should close or reopen.
            } else if panel_was_foreground.replace(false) {
                close_quick_panel(
                    &state,
                    &main_weak,
                    &ball_weak,
                    &panel_weak,
                    "快速面板失去前台焦点：搜索、秘密、二级输入和草稿已清理",
                );
            }
        });
    }

    slint::run_event_loop()
}
