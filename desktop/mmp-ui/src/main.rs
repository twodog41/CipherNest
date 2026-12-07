#![cfg_attr(not(test), windows_subsystem = "windows")]
#![deny(unsafe_code)]

use std::cell::{Cell, RefCell};
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Local};
#[cfg(target_os = "windows")]
use i_slint_backend_winit::winit::platform::windows::WindowExtWindows;
use i_slint_backend_winit::{EventResult, WinitWindowAccessor, winit::event::WindowEvent};
use mmp_desktop::{
    AllowedActions, AuditChangedFieldsV1, AuditEventTypeV1, AuthenticatedAuditEventSummary,
    AuthenticatedEntrySummary, AuthenticatedHistorySummary, AuthenticatedRecoveryInspectionV1,
    AuthorizationAction, AuthorizationPolicy, AuthorizationSource, DesktopEntryCreationError,
    DesktopEntryDeletionError, DesktopEntryModificationError, DesktopEntryUpdate,
    DesktopMasterPasswordChangeError, DesktopNewEntry, DesktopPasswordGenerationError,
    DesktopPasswordGenerationOptions, DesktopPictureUnlockConfigurationError,
    DesktopPictureUnlockError, DesktopRecoveryInspectionError, DesktopRecoveryRestoreError,
    DesktopSecondaryChallengeError, DesktopSecondaryProtection, DesktopSecurityRuntime,
    DesktopSettingsChangeError, DesktopSettingsUpdate, DesktopVaultCreationError, EntryId,
    HistoryId, HistoryPruneSelectionV1, HistoryReasonV1, LeaseId, LeaseUse, LocalVaultProfile,
    LockReason, MAX_CREDENTIAL_FILE_LENGTH, MAX_ENTRY_VALIDITY_DAYS, MIN_ENTRY_VALIDITY_DAYS,
    PasswordHistoryPolicyV1, RecoveryRevisionRelation, SecondaryPasswordChallengeError,
    SecretBytes, ThemeModeV1, VaultSettingsV1, create_local_profile, create_new_vault_v1_at_path,
    discover_local_profiles, encode_picture_gesture, picture_unlock_image_for_vault,
    picture_unlock_sidecar_path_for_vault, prepare_default_vault_path,
    prepare_picture_unlock_image_for_display, recovery_path_for_vault,
};
use slint::{
    CloseRequestResponse, ComponentHandle, Image, ModelRc, PhysicalPosition, SharedString,
    TimerMode, VecModel,
};

slint::slint! {
    export {
        AppTray, AppWindow, FloatingBall, QuickPanel, UiAuditEvent, UiEntrySummary,
        UiHistorySummary, UiVaultProfile
    } from "ui/app.slint";
}

#[derive(Clone, Copy)]
enum HistoryAction {
    Reveal,
    Restore,
    Delete,
    Clear,
}

#[derive(Clone, Copy)]
enum ValidatedHistoryAction {
    Reveal(HistoryId),
    Restore(HistoryId),
    Delete(HistoryId),
    Clear,
}

enum BackendCommand {
    SelectProfile {
        profile_id: String,
    },
    CreateLocalProfile {
        display_name: String,
        password: SecretBytes,
        confirmation: SecretBytes,
    },
    CreateVault {
        password: SecretBytes,
        confirmation: SecretBytes,
    },
    UnlockVault {
        password: SecretBytes,
    },
    UnlockVaultWithPicture {
        points: Vec<(f32, f32)>,
    },
    LockVault,
    CreateEntry {
        name: String,
        username: String,
        password: SecretBytes,
        confirmation: SecretBytes,
        secondary_password: Option<SecretBytes>,
        secondary_confirmation: Option<SecretBytes>,
        secondary_hint: String,
        validity_days: Option<u32>,
        credential_file_name: Option<String>,
    },
    RequestEdit {
        entry_id: String,
    },
    ModifyEntry {
        entry_id: String,
        name: String,
        username: String,
        replacement_password: Option<SecretBytes>,
        confirmation: Option<SecretBytes>,
        secondary_password: Option<SecretBytes>,
        validity_days: Option<u32>,
        credential_file_name: Option<String>,
    },
    RequestDelete {
        entry_id: String,
    },
    DeleteEntry {
        entry_id: String,
        confirmation_name: String,
        secondary_password: Option<SecretBytes>,
    },
    InspectRecovery {
        current_password: SecretBytes,
        recovery_password: SecretBytes,
    },
    ConfirmRecovery {
        current_password: SecretBytes,
        recovery_password: SecretBytes,
    },
    CancelRecovery,
    SaveSettings {
        update: DesktopSettingsUpdate,
    },
    ChangeMasterPassword {
        current_password: SecretBytes,
        new_password: SecretBytes,
        confirmation: SecretBytes,
    },
    ConfigurePictureUnlock {
        image_path: PathBuf,
        points: Vec<(f32, f32)>,
        current_password: SecretBytes,
    },
    SearchEntries {
        query: String,
    },
    SearchAuditEvents {
        query: String,
    },
    RequestHistory {
        entry_id: String,
    },
    HistoryAction {
        action: HistoryAction,
        entry_id: String,
        history_id: String,
        master_password: SecretBytes,
        secondary_password: Option<SecretBytes>,
    },
    HideHistoryReveal,
    RequestReveal {
        entry_id: String,
    },
    SubmitSecondaryReveal {
        entry_id: String,
        secondary_password: SecretBytes,
    },
    CopyRevealed {
        entry_id: String,
    },
    HideRevealed,
    GeneratePassword {
        options: DesktopPasswordGenerationOptions,
    },
    CopyGeneratedPassword,
    HideGeneratedPassword,
    QuickSearch {
        query: String,
    },
    QuickRequestReveal {
        entry_id: String,
    },
    QuickSubmitSecondaryReveal {
        entry_id: String,
        secondary_password: SecretBytes,
    },
    QuickCopyRevealed {
        entry_id: String,
    },
    QuickModifyPassword {
        entry_id: String,
        replacement_password: SecretBytes,
        confirmation: SecretBytes,
        secondary_password: Option<SecretBytes>,
    },
    QuickPanelClosed,
    Stop,
}

const REVEAL_LEASE_LIFETIME: Duration = Duration::from_secs(10);
const GENERATED_PASSWORD_LIFETIME: Duration = Duration::from_secs(30);
const QUICK_PANEL_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const BALL_STATE_FILE_NAME: &str = "floating-ball-position-v1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct BallPositionV1 {
    monitor_x: i32,
    monitor_y: i32,
    offset_x: i32,
    offset_y: i32,
    scale_milli: u32,
}

#[derive(Clone, Copy)]
struct ActiveReveal {
    entry_id: EntryId,
    lease_id: LeaseId,
    expires_at: Instant,
}

struct ActiveGeneratedPassword {
    password: SecretBytes,
    expires_at: Instant,
}

struct UiEntryData {
    id: String,
    initial: String,
    name: String,
    account: String,
    protected_entry: bool,
    expiry_text: String,
    expired: bool,
    credential_file: bool,
}

struct UiAuditEventData {
    sequence: u64,
    timestamp: String,
    event_type: String,
    subject: String,
    details: String,
    warning: bool,
}

struct UiHistoryData {
    id: String,
    timestamp: String,
    reason: String,
}

struct UiProfileData {
    id: String,
    name: String,
    picture_available: bool,
}

#[derive(Default)]
struct PictureGestureUiState {
    unlock: Vec<(f32, f32)>,
    setup_first: Option<Vec<(f32, f32)>>,
    setup_current: Vec<(f32, f32)>,
    setup_confirmed: Option<Vec<(f32, f32)>>,
}

struct EntryActionPrompt {
    entry_id: EntryId,
    name: String,
    username: String,
    protected_entry: bool,
    secondary_hint: String,
    expires_at_unix_millis: Option<u64>,
    credential_file_name: Option<String>,
}

struct ImportedCredentialFile {
    name: String,
    contents: SecretBytes,
}

#[derive(Default)]
struct CredentialFileUiState {
    new_entry: Option<ImportedCredentialFile>,
    edit_entry: Option<ImportedCredentialFile>,
}

enum BackendEvent {
    Ready {
        profiles: Vec<UiProfileData>,
    },
    ProfileSelected {
        profile_id: String,
        profile_name: String,
        vault_exists: bool,
        recovery_available: bool,
        path_label: String,
        picture_image_path: Option<PathBuf>,
    },
    ProfilesChanged {
        profiles: Vec<UiProfileData>,
    },
    Unlocked {
        revision: u64,
        entries: Vec<UiEntryData>,
        message: String,
    },
    Locked {
        vault_exists: bool,
        message: String,
    },
    OperationFailed {
        vault_exists: bool,
        message: String,
    },
    UnlockedOperationFailed {
        message: String,
    },
    SearchResults {
        entries: Vec<UiEntryData>,
    },
    AuditResults {
        events: Vec<UiAuditEventData>,
    },
    HistoryReady {
        entry_id: String,
        name: String,
        protected_entry: bool,
        secondary_hint: String,
        histories: Vec<UiHistoryData>,
        revision: Option<u64>,
        message: String,
    },
    HistoryRevealed {
        history_id: String,
        password: String,
    },
    HistoryRevealHidden,
    EditReady {
        entry_id: String,
        name: String,
        username: String,
        protected_entry: bool,
        secondary_hint: String,
        validity_days: String,
        expiry_status: String,
        credential_file_name: String,
    },
    DeleteReady {
        entry_id: String,
        name: String,
        protected_entry: bool,
        secondary_hint: String,
    },
    RecoveryReady {
        current_revision: u64,
        recovery_revision: u64,
        current_entry_count: usize,
        recovery_entry_count: usize,
        current_modified: String,
        recovery_modified: String,
        relation: String,
    },
    SettingsApplied {
        settings: VaultSettingsV1,
        revision: Option<u64>,
        message: Option<String>,
    },
    SecondaryChallenge {
        entry_id: String,
        name: String,
        hint: String,
    },
    Revealed {
        entry_id: String,
        password: String,
        credential_file_name: String,
    },
    RevealHidden,
    Copied {
        clear_after_seconds: u64,
    },
    PasswordGenerated {
        password: String,
    },
    GeneratedPasswordHidden,
    PictureUnlockConfigured {
        image_path: PathBuf,
    },
    PictureUnlockUnavailable,
    Fatal {
        message: String,
    },
}

enum QuickPanelEvent {
    SearchResults(Vec<UiEntryData>),
    SecondaryChallenge { hint: String },
    Revealed { entry_id: String, password: String },
    RevealHidden,
    Copied { clear_after_seconds: u64 },
    Saved,
    Failed(String),
}

fn main() -> Result<(), slint::PlatformError> {
    let ui = AppWindow::new()?;
    let floating_ball = FloatingBall::new()?;
    let quick_panel = QuickPanel::new()?;
    let tray = AppTray::new()?;
    schedule_intro_animation(&ui);

    let vault_path = match prepare_default_vault_path() {
        Ok(path) => path,
        Err(_error) => {
            ui.set_backend_ready(false);
            ui.set_operation_busy(false);
            ui.set_status_message("无法准备当前用户的本地保险库目录。".into());
            return ui.run();
        }
    };
    let ball_state_path = vault_path.with_file_name(BALL_STATE_FILE_NAME);
    let quick_activity = Rc::new(Cell::new(Instant::now()));
    let picture_gestures = Rc::new(RefCell::new(PictureGestureUiState::default()));
    let credential_files = Rc::new(RefCell::new(CredentialFileUiState::default()));

    let (commands, receiver) = mpsc::channel();
    connect_ui_commands(&ui, &commands, &picture_gestures, &credential_files);
    connect_file_drop(&ui, &picture_gestures, &credential_files);
    connect_quick_panel_commands(&quick_panel, &commands, &quick_activity);
    let worker =
        match spawn_backend_worker(vault_path, receiver, ui.as_weak(), quick_panel.as_weak()) {
            Ok(worker) => worker,
            Err(_error) => {
                ui.set_backend_ready(false);
                ui.set_operation_busy(false);
                ui.set_status_message("无法启动本地安全工作线程。".into());
                return ui.run();
            }
        };

    let shell_timers = connect_desktop_shell(
        &ui,
        &floating_ball,
        &quick_panel,
        &tray,
        &commands,
        ball_state_path,
        &quick_activity,
    );
    ui.show()?;
    let _ = ui
        .window()
        .with_winit_window(|window| window.set_content_protected(true));
    floating_ball.show()?;
    tray.show()?;
    let run_result = slint::run_event_loop();
    drop(shell_timers);
    let _send_result = commands.send(BackendCommand::Stop);
    let _worker_result = worker.join();
    run_result
}

fn schedule_intro_animation(ui: &AppWindow) {
    let weak = ui.as_weak();
    slint::Timer::single_shot(Duration::from_millis(40), move || {
        if let Some(ui) = weak.upgrade() {
            ui.set_ui_ready(true);
        }
    });
}

fn clear_quick_panel_view(panel: &QuickPanel, clear_query: bool, status: &str) {
    if clear_query {
        panel.set_query(SharedString::new());
        panel.set_results(ModelRc::new(VecModel::default()));
        panel.set_result_count(0);
        panel.set_selected_id(SharedString::new());
        panel.set_selected_name(SharedString::new());
        panel.set_selected_account(SharedString::new());
        panel.set_selected_protected(false);
        panel.set_selected_expiry_text(SharedString::new());
        panel.set_selected_expired(false);
    }
    panel.set_revealed_id(SharedString::new());
    panel.set_revealed_password(SharedString::new());
    panel.set_secondary_open(false);
    panel.set_secondary_hint(SharedString::new());
    panel.set_secondary_input(SharedString::new());
    panel.set_edit_open(false);
    panel.set_edit_password(SharedString::new());
    panel.set_edit_confirmation(SharedString::new());
    panel.set_edit_secondary(SharedString::new());
    panel.set_busy(false);
    panel.set_status_text(status.into());
}

fn position_quick_panel_near_ball(ball: &FloatingBall, panel: &QuickPanel) {
    let ball_position = ball.window().position();
    let scale = ball.window().scale_factor();
    let bounds = ball
        .window()
        .with_winit_window(|window| {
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
        })
        .flatten();
    let (x, y) = quick_panel_coordinates(ball_position.x, ball_position.y, scale, bounds);
    panel.window().set_position(PhysicalPosition::new(x, y));
}

fn quick_panel_coordinates(
    ball_x: i32,
    ball_y: i32,
    scale: f32,
    monitor: Option<(i32, i32, i32, i32)>,
) -> (i32, i32) {
    let ball_size = (56.0 * scale) as i32;
    let panel_width = (430.0 * scale) as i32;
    let panel_height = (560.0 * scale) as i32;
    let gap = (10.0 * scale) as i32;
    let margin = (8.0 * scale) as i32;
    if let Some((mx, my, width, height)) = monitor {
        let min_x = mx + margin;
        let min_y = my + margin;
        let max_x = mx + width - panel_width - margin;
        let max_y = my + height - panel_height - margin;
        let right_x = ball_x + ball_size + gap;
        let left_x = ball_x - panel_width - gap;
        let x = if right_x <= max_x { right_x } else { left_x };
        (
            x.clamp(min_x, max_x.max(min_x)),
            ball_y.clamp(min_y, max_y.max(min_y)),
        )
    } else {
        (ball_x + ball_size + gap, ball_y)
    }
}

fn parse_ball_position(text: &str) -> Option<BallPositionV1> {
    let mut fields = text.split_ascii_whitespace();
    if fields.next()? != "MMPBALL1" {
        return None;
    }
    let state = BallPositionV1 {
        monitor_x: fields.next()?.parse().ok()?,
        monitor_y: fields.next()?.parse().ok()?,
        offset_x: fields.next()?.parse().ok()?,
        offset_y: fields.next()?.parse().ok()?,
        scale_milli: fields.next()?.parse().ok()?,
    };
    let coordinates = [
        state.monitor_x,
        state.monitor_y,
        state.offset_x,
        state.offset_y,
    ];
    (fields.next().is_none()
        && coordinates
            .into_iter()
            .all(|value| value.unsigned_abs() <= 1_000_000)
        && (250..=8_000).contains(&state.scale_milli))
    .then_some(state)
}

fn load_ball_position(path: &Path) -> Option<BallPositionV1> {
    if fs::metadata(path).ok()?.len() > 256 {
        return None;
    }
    parse_ball_position(&fs::read_to_string(path).ok()?)
}

fn save_ball_position(ball: &FloatingBall, path: &Path) {
    let position = ball.window().position();
    let state = ball
        .window()
        .with_winit_window(|window| {
            window.current_monitor().map(|monitor| {
                let origin = monitor.position();
                BallPositionV1 {
                    monitor_x: origin.x,
                    monitor_y: origin.y,
                    offset_x: position.x - origin.x,
                    offset_y: position.y - origin.y,
                    scale_milli: (monitor.scale_factor() * 1_000.0).round() as u32,
                }
            })
        })
        .flatten();
    let Some(state) = state else { return };
    let serialized = format!(
        "MMPBALL1 {} {} {} {} {}\n",
        state.monitor_x, state.monitor_y, state.offset_x, state.offset_y, state.scale_milli
    );
    // ponytail: a crash may lose only this non-secret preference; use atomic replace if it grows.
    let _ = fs::write(path, serialized);
}

fn clamp_ball_coordinates(x: i32, y: i32, scale: f64, monitor: (i32, i32, i32, i32)) -> (i32, i32) {
    let (mx, my, width, height) = monitor;
    let margin = (8.0 * scale).round() as i32;
    let ball_size = (56.0 * scale).round() as i32;
    let max_x = mx + width - ball_size - margin;
    let max_y = my + height - ball_size - margin;
    (
        x.clamp(mx + margin, max_x.max(mx + margin)),
        y.clamp(my + margin, max_y.max(my + margin)),
    )
}

fn restore_ball_position(ball: &FloatingBall, path: &Path) -> Option<PhysicalPosition> {
    let saved = load_ball_position(path)?;
    ball.window()
        .with_winit_window(|window| {
            let monitor = window
                .available_monitors()
                .find(|monitor| {
                    let origin = monitor.position();
                    origin.x == saved.monitor_x && origin.y == saved.monitor_y
                })
                .or_else(|| window.primary_monitor())
                .or_else(|| window.current_monitor())?;
            let origin = monitor.position();
            let size = monitor.size();
            let scale = monitor.scale_factor();
            let saved_scale = f64::from(saved.scale_milli) / 1_000.0;
            let x = origin.x + (f64::from(saved.offset_x) * scale / saved_scale).round() as i32;
            let y = origin.y + (f64::from(saved.offset_y) * scale / saved_scale).round() as i32;
            let (x, y) = clamp_ball_coordinates(
                x,
                y,
                scale,
                (origin.x, origin.y, size.width as i32, size.height as i32),
            );
            Some(PhysicalPosition::new(x, y))
        })
        .flatten()
}

fn close_quick_panel(
    ball: &slint::Weak<FloatingBall>,
    panel: &slint::Weak<QuickPanel>,
    commands: &Sender<BackendCommand>,
    reason: &str,
) {
    if let Some(ball) = ball.upgrade() {
        ball.set_panel_visible(false);
    }
    if let Some(panel) = panel.upgrade() {
        clear_quick_panel_view(&panel, true, reason);
        let _ = panel.hide();
    }
    let _ = commands.send(BackendCommand::QuickPanelClosed);
}

fn open_quick_panel(
    main: &slint::Weak<AppWindow>,
    ball: &slint::Weak<FloatingBall>,
    panel: &slint::Weak<QuickPanel>,
    panel_was_focused: &Rc<Cell<bool>>,
) {
    let (Some(main), Some(ball), Some(panel)) = (main.upgrade(), ball.upgrade(), panel.upgrade())
    else {
        return;
    };
    panel_was_focused.set(false);
    panel.set_locked(!main.get_vault_unlocked());
    if !main.get_vault_unlocked() {
        clear_quick_panel_view(&panel, true, "保险库已锁定；请在主界面解锁。");
    }
    position_quick_panel_near_ball(&ball, &panel);
    ball.set_panel_visible(true);
    let _ = panel.show();
    let _ = panel.window().with_winit_window(|window| {
        window.set_content_protected(true);
        #[cfg(target_os = "windows")]
        window.set_skip_taskbar(true);
    });
}

fn connect_desktop_shell(
    ui: &AppWindow,
    floating_ball: &FloatingBall,
    quick_panel: &QuickPanel,
    tray: &AppTray,
    commands: &Sender<BackendCommand>,
    ball_state_path: PathBuf,
    quick_activity: &Rc<Cell<Instant>>,
) -> (slint::Timer, slint::Timer, slint::Timer) {
    let main = ui.as_weak();
    let ball = floating_ball.as_weak();
    let panel = quick_panel.as_weak();
    let panel_was_focused = Rc::new(Cell::new(false));
    let manual_ball_visible = Rc::new(Cell::new(false));
    let last_ball_setting = Rc::new(Cell::new(true));
    let privacy_hidden = Rc::new(Cell::new(false));

    {
        let main = main.clone();
        quick_panel.on_show_main(move || {
            if let Some(main) = main.upgrade() {
                let _ = main.show();
            }
        });
    }
    {
        let ball = ball.clone();
        let panel = panel.clone();
        let commands = commands.clone();
        quick_panel.on_close_panel(move || {
            close_quick_panel(&ball, &panel, &commands, "快速面板已收起；临时状态已清理。");
        });
    }
    {
        let main = main.clone();
        let ball = ball.clone();
        let panel = panel.clone();
        let panel_was_focused = panel_was_focused.clone();
        let commands = commands.clone();
        let quick_activity = quick_activity.clone();
        floating_ball.on_toggle_panel(move || {
            if ball.upgrade().is_some_and(|ball| ball.get_panel_visible()) {
                close_quick_panel(&ball, &panel, &commands, "快速面板已收起；临时状态已清理。");
            } else {
                quick_activity.set(Instant::now());
                open_quick_panel(&main, &ball, &panel, &panel_was_focused);
            }
        });
    }
    {
        let ball = ball.clone();
        let panel = panel.clone();
        let commands = commands.clone();
        floating_ball.on_drag_window(move || {
            if ball.upgrade().is_some_and(|ball| ball.get_panel_visible()) {
                close_quick_panel(&ball, &panel, &commands, "悬浮球移动；临时状态已清理。");
            }
            if let Some(ball) = ball.upgrade() {
                let _ = ball
                    .window()
                    .with_winit_window(|window| window.drag_window());
            }
        });
    }

    {
        let main = main.clone();
        tray.on_show_main(move || {
            if let Some(main) = main.upgrade() {
                let _ = main.show();
            }
        });
    }
    {
        let ball = ball.clone();
        let manual_ball_visible = manual_ball_visible.clone();
        let privacy_hidden = privacy_hidden.clone();
        tray.on_show_ball(move || {
            privacy_hidden.set(false);
            manual_ball_visible.set(true);
            if let Some(ball) = ball.upgrade() {
                let _ = ball.show();
            }
        });
    }
    {
        let main = main.clone();
        let ball = ball.clone();
        let panel = panel.clone();
        let panel_was_focused = panel_was_focused.clone();
        let privacy_hidden = privacy_hidden.clone();
        let quick_activity = quick_activity.clone();
        tray.on_show_panel(move || {
            privacy_hidden.set(false);
            quick_activity.set(Instant::now());
            open_quick_panel(&main, &ball, &panel, &panel_was_focused);
        });
    }
    {
        let ball = ball.clone();
        let panel = panel.clone();
        let commands = commands.clone();
        let privacy_hidden = privacy_hidden.clone();
        let manual_ball_visible = manual_ball_visible.clone();
        tray.on_hide_overlays(move || {
            privacy_hidden.set(true);
            manual_ball_visible.set(false);
            close_quick_panel(
                &ball,
                &panel,
                &commands,
                "屏幕共享隐藏已启用；快速面板临时状态已清理。",
            );
            if let Some(ball) = ball.upgrade() {
                let _ = ball.hide();
            }
        });
    }
    {
        let commands = commands.clone();
        tray.on_lock_vault(move || {
            let _ = commands.send(BackendCommand::LockVault);
        });
    }
    tray.on_quit_app(|| {
        let _ = slint::quit_event_loop();
    });

    {
        let ball = ball.clone();
        let panel = panel.clone();
        let commands = commands.clone();
        quick_panel.window().on_close_requested(move || {
            close_quick_panel(&ball, &panel, &commands, "快速面板已关闭；临时状态已清理。");
            CloseRequestResponse::HideWindow
        });
    }
    ui.window()
        .on_close_requested(|| CloseRequestResponse::HideWindow);

    let initial_position = slint::Timer::default();
    {
        let ball = ball.clone();
        let ball_state_path = ball_state_path.clone();
        initial_position.start(
            TimerMode::SingleShot,
            Duration::from_millis(250),
            move || {
                let Some(ball) = ball.upgrade() else { return };
                #[cfg(target_os = "windows")]
                let _ = ball
                    .window()
                    .with_winit_window(|window| window.set_skip_taskbar(true));
                let position = restore_ball_position(&ball, &ball_state_path).or_else(|| {
                    ball.window()
                        .with_winit_window(|window| {
                            window.current_monitor().map(|monitor| {
                                let origin = monitor.position();
                                let size = monitor.size();
                                PhysicalPosition::new(
                                    origin.x + size.width as i32 - 80,
                                    origin.y + 160,
                                )
                            })
                        })
                        .flatten()
                });
                if let Some(position) = position {
                    ball.window().set_position(position);
                }
            },
        );
    }

    let last_locked = Rc::new(Cell::new(true));
    let last_ball_position = Rc::new(Cell::new(None));
    let position_changed_at = Rc::new(Cell::new(None));
    let last_saved_position = Rc::new(Cell::new(None));
    let state_sync = slint::Timer::default();
    {
        let main = main.clone();
        let ball = ball.clone();
        let panel = panel.clone();
        let commands = commands.clone();
        let last_locked = last_locked.clone();
        let manual_ball_visible = manual_ball_visible.clone();
        let last_ball_setting = last_ball_setting.clone();
        let privacy_hidden = privacy_hidden.clone();
        let last_ball_position = last_ball_position.clone();
        let position_changed_at = position_changed_at.clone();
        let last_saved_position = last_saved_position.clone();
        let ball_state_path = ball_state_path.clone();
        state_sync.start(TimerMode::Repeated, Duration::from_millis(100), move || {
            let (Some(main), Some(ball), Some(panel)) =
                (main.upgrade(), ball.upgrade(), panel.upgrade())
            else {
                return;
            };
            let locked = !main.get_vault_unlocked();
            ball.set_locked(locked);
            ball.set_accent(main.get_accent());
            ball.set_effects_enabled(main.get_effects_enabled());
            panel.set_locked(locked);
            panel.set_dark_mode(main.get_dark_mode());
            panel.set_accent(main.get_accent());
            panel.set_effects_enabled(main.get_effects_enabled());
            let ball_enabled = main.get_floating_ball_enabled();
            if last_ball_setting.replace(ball_enabled) != ball_enabled {
                manual_ball_visible.set(false);
            }
            if last_locked.replace(locked) != locked && locked {
                clear_quick_panel_view(&panel, true, "保险库已锁定；所有临时状态已清理。");
                let _ = commands.send(BackendCommand::QuickPanelClosed);
            }
            if !privacy_hidden.get() && (ball_enabled || manual_ball_visible.get()) {
                let _ = ball.show();
            } else {
                let _ = ball.hide();
            }
            let position = ball.window().position();
            let coordinates = (position.x, position.y);
            if last_ball_position.replace(Some(coordinates)) != Some(coordinates) {
                position_changed_at.set(Some(Instant::now()));
            } else if position_changed_at
                .get()
                .is_some_and(|changed| changed.elapsed() >= Duration::from_millis(500))
                && last_saved_position.get() != Some(coordinates)
            {
                save_ball_position(&ball, &ball_state_path);
                last_saved_position.set(Some(coordinates));
                position_changed_at.set(None);
            }
        });
    }

    let focus_guard = slint::Timer::default();
    {
        let ball = ball.clone();
        let panel = panel.clone();
        let commands = commands.clone();
        let panel_was_focused = panel_was_focused.clone();
        let quick_activity = quick_activity.clone();
        focus_guard.start(TimerMode::Repeated, Duration::from_millis(100), move || {
            if !ball.upgrade().is_some_and(|ball| ball.get_panel_visible()) {
                panel_was_focused.set(false);
                return;
            }
            let panel_focused = panel
                .upgrade()
                .and_then(|panel| {
                    panel
                        .window()
                        .with_winit_window(|window| window.has_focus())
                })
                .unwrap_or(false);
            let ball_focused = ball
                .upgrade()
                .and_then(|ball| ball.window().with_winit_window(|window| window.has_focus()))
                .unwrap_or(false);
            if quick_activity.get().elapsed() >= QUICK_PANEL_IDLE_TIMEOUT {
                close_quick_panel(
                    &ball,
                    &panel,
                    &commands,
                    "快速面板已空闲 30 秒；搜索与临时状态已清理。",
                );
            } else if panel_focused {
                panel_was_focused.set(true);
            } else if !ball_focused && panel_was_focused.replace(false) {
                close_quick_panel(
                    &ball,
                    &panel,
                    &commands,
                    "快速面板失去焦点；搜索、密码和验证输入已清理。",
                );
            }
        });
    }

    (initial_position, state_sync, focus_guard)
}

fn connect_file_drop(
    ui: &AppWindow,
    picture_gestures: &Rc<RefCell<PictureGestureUiState>>,
    credential_files: &Rc<RefCell<CredentialFileUiState>>,
) {
    let weak = ui.as_weak();
    let gesture_state = picture_gestures.clone();
    let credential_state = credential_files.clone();
    ui.window().on_winit_window_event(move |_window, event| {
        let WindowEvent::DroppedFile(path) = event else {
            return EventResult::Propagate;
        };
        let Some(ui) = weak.upgrade() else {
            return EventResult::Propagate;
        };
        if ui.get_picture_settings_open() {
            let valid_size = fs::metadata(path).is_ok_and(|metadata| {
                metadata.is_file() && metadata.len() > 0 && metadata.len() <= 32 * 1024 * 1024
            });
            if !valid_size {
                ui.set_status_message("图片必须是小于 32 MiB 的本地 PNG 或 JPEG 文件。".into());
                return EventResult::PreventDefault;
            }
            match Image::load_from_path(path.as_path()) {
                Ok(image) => {
                    *gesture_state.borrow_mut() = PictureGestureUiState::default();
                    ui.set_picture_setup_image(image);
                    ui.set_picture_setup_image_path(path.to_string_lossy().into_owned().into());
                    ui.set_picture_setup_round(1);
                    ui.set_picture_setup_click_count(0);
                    ui.set_status_message("图片已载入；请依次点击至少 6 个位置。".into());
                }
                Err(_error) => {
                    ui.set_status_message("无法解码该图片；请选择 PNG 或 JPEG。".into());
                }
            }
            return EventResult::PreventDefault;
        }

        if !ui.get_new_entry_open() && !ui.get_edit_open() {
            return EventResult::Propagate;
        }
        let valid_size = fs::metadata(path).is_ok_and(|metadata| {
            metadata.is_file()
                && metadata.len() > 0
                && metadata.len() <= MAX_CREDENTIAL_FILE_LENGTH as u64
        });
        let Some(file_name) = path.file_name().and_then(|name| name.to_str()) else {
            ui.set_status_message("密码文件名必须是有效文本。".into());
            return EventResult::PreventDefault;
        };
        if !valid_size {
            ui.set_status_message("密码文件必须是 1 字节至 64 KiB 的本地 UTF-8 文本文件。".into());
            return EventResult::PreventDefault;
        }
        let Ok(contents) = fs::read(path) else {
            ui.set_status_message("无法读取该密码文件；原密码档未改变。".into());
            return EventResult::PreventDefault;
        };
        if core::str::from_utf8(&contents).is_err() {
            ui.set_status_message("密码文件不是 UTF-8 文本；首版暂不接受二进制文件。".into());
            return EventResult::PreventDefault;
        }
        let imported = ImportedCredentialFile {
            name: file_name.to_owned(),
            contents: SecretBytes::new(contents),
        };
        if ui.get_edit_open() {
            credential_state.borrow_mut().edit_entry = Some(imported);
            ui.set_edit_entry_file_name(file_name.into());
            ui.set_status_message("新密码文件已载入；保存后会替换当前密码内容。".into());
        } else {
            credential_state.borrow_mut().new_entry = Some(imported);
            ui.set_new_entry_file_name(file_name.into());
            ui.set_status_message("密码文件已载入；保存时会使用现有独立数据密钥链路加密。".into());
        }
        EventResult::PreventDefault
    });
}

fn connect_ui_commands(
    ui: &AppWindow,
    commands: &Sender<BackendCommand>,
    picture_gestures: &Rc<RefCell<PictureGestureUiState>>,
    credential_files: &Rc<RefCell<CredentialFileUiState>>,
) {
    let select_commands = commands.clone();
    let select_ui = ui.as_weak();
    let select_gestures = picture_gestures.clone();
    ui.on_select_profile(move |profile_id| {
        *select_gestures.borrow_mut() = PictureGestureUiState::default();
        if select_commands
            .send(BackendCommand::SelectProfile {
                profile_id: profile_id.to_string(),
            })
            .is_err()
        {
            publish_ui(
                select_ui.clone(),
                BackendEvent::Fatal {
                    message: "本地安全工作线程已停止；无法选择保险库。".to_owned(),
                },
            );
        }
    });

    let profile_commands = commands.clone();
    let profile_ui = ui.as_weak();
    ui.on_create_local_profile(move |name, password, confirmation| {
        if profile_commands
            .send(BackendCommand::CreateLocalProfile {
                display_name: name.to_string(),
                password: SecretBytes::from_utf8(password.to_string()),
                confirmation: SecretBytes::from_utf8(confirmation.to_string()),
            })
            .is_err()
        {
            publish_ui(
                profile_ui.clone(),
                BackendEvent::Fatal {
                    message: "本地安全工作线程已停止；新账户未创建。".to_owned(),
                },
            );
        }
    });

    let create_commands = commands.clone();
    let create_ui = ui.as_weak();
    ui.on_create_vault(move |password, confirmation| {
        let command = BackendCommand::CreateVault {
            password: SecretBytes::from_utf8(password.to_string()),
            confirmation: SecretBytes::from_utf8(confirmation.to_string()),
        };
        if create_commands.send(command).is_err() {
            publish_ui(
                create_ui.clone(),
                BackendEvent::Fatal {
                    message: "本地安全工作线程已停止；保险库仍保持锁定。".to_owned(),
                },
            );
        }
    });

    let unlock_commands = commands.clone();
    let unlock_ui = ui.as_weak();
    ui.on_unlock_vault(move |password| {
        let command = BackendCommand::UnlockVault {
            password: SecretBytes::from_utf8(password.to_string()),
        };
        if unlock_commands.send(command).is_err() {
            publish_ui(
                unlock_ui.clone(),
                BackendEvent::Fatal {
                    message: "本地安全工作线程已停止；保险库仍保持锁定。".to_owned(),
                },
            );
        }
    });

    let unlock_points = picture_gestures.clone();
    ui.on_picture_unlock_point(move |x, y| {
        let mut state = unlock_points.borrow_mut();
        if state.unlock.len() < 16 && (0.0..1.0).contains(&x) && (0.0..1.0).contains(&y) {
            state.unlock.push((x, y));
        }
        state.unlock.len() as i32
    });
    let reset_unlock_points = picture_gestures.clone();
    ui.on_reset_picture_unlock(move || {
        reset_unlock_points.borrow_mut().unlock.clear();
    });
    let picture_unlock_commands = commands.clone();
    let picture_unlock_ui = ui.as_weak();
    let submit_unlock_points = picture_gestures.clone();
    ui.on_unlock_vault_picture(move || {
        let points = std::mem::take(&mut submit_unlock_points.borrow_mut().unlock);
        if picture_unlock_commands
            .send(BackendCommand::UnlockVaultWithPicture { points })
            .is_err()
        {
            publish_ui(
                picture_unlock_ui.clone(),
                BackendEvent::Fatal {
                    message: "本地安全工作线程已停止；保险库仍保持锁定。".to_owned(),
                },
            );
        }
    });

    let setup_points = picture_gestures.clone();
    ui.on_picture_setup_point(move |x, y| {
        let mut state = setup_points.borrow_mut();
        if state.setup_current.len() < 16 && (0.0..1.0).contains(&x) && (0.0..1.0).contains(&y) {
            state.setup_current.push((x, y));
        }
        state.setup_current.len() as i32
    });
    let reset_setup_points = picture_gestures.clone();
    ui.on_reset_picture_setup(move || {
        let mut state = reset_setup_points.borrow_mut();
        state.setup_first = None;
        state.setup_current.clear();
        state.setup_confirmed = None;
    });
    let finish_setup_points = picture_gestures.clone();
    ui.on_finish_picture_setup_round(move || {
        let mut state = finish_setup_points.borrow_mut();
        if encode_picture_gesture(&state.setup_current).is_err() {
            return -1;
        }
        if state.setup_first.is_none() {
            state.setup_first = Some(std::mem::take(&mut state.setup_current));
            return 1;
        }
        let first = state.setup_first.take().unwrap_or_default();
        let second = std::mem::take(&mut state.setup_current);
        let matches = encode_picture_gesture(&first)
            .ok()
            .zip(encode_picture_gesture(&second).ok())
            .is_some_and(|(left, right)| left.expose_secret() == right.expose_secret());
        if matches {
            state.setup_confirmed = Some(first);
            2
        } else {
            state.setup_confirmed = None;
            0
        }
    });
    let configure_commands = commands.clone();
    let configure_ui = ui.as_weak();
    let configure_points = picture_gestures.clone();
    ui.on_configure_picture_unlock(move |image_path, current_password| {
        let points = configure_points.borrow_mut().setup_confirmed.take();
        let Some(points) = points else {
            if let Some(ui) = configure_ui.upgrade() {
                ui.set_operation_busy(false);
                ui.set_status_message("请先完成两遍相同的图片点击顺序。".into());
            }
            return;
        };
        if configure_commands
            .send(BackendCommand::ConfigurePictureUnlock {
                image_path: PathBuf::from(image_path.to_string()),
                points,
                current_password: SecretBytes::from_utf8(current_password.to_string()),
            })
            .is_err()
        {
            publish_ui(
                configure_ui.clone(),
                BackendEvent::Fatal {
                    message: "本地安全工作线程已停止；图片解锁未保存。".to_owned(),
                },
            );
        }
    });

    let lock_commands = commands.clone();
    let lock_ui = ui.as_weak();
    ui.on_lock_vault(move || {
        if lock_commands.send(BackendCommand::LockVault).is_err() {
            publish_ui(
                lock_ui.clone(),
                BackendEvent::Fatal {
                    message: "本地安全工作线程已停止；界面数据已经隐藏。".to_owned(),
                },
            );
        }
    });

    let clear_files = credential_files.clone();
    ui.on_clear_imported_file(move |editing| {
        if editing {
            clear_files.borrow_mut().edit_entry = None;
        } else {
            clear_files.borrow_mut().new_entry = None;
        }
    });

    let entry_commands = commands.clone();
    let entry_ui = ui.as_weak();
    let new_entry_file = credential_files.clone();
    ui.on_create_entry(
        move |name,
              username,
              password,
              confirmation,
              protected,
              secondary_password,
              secondary_confirmation,
              secondary_hint,
              validity_days| {
            let validity_days = match parse_validity_days(&validity_days) {
                Ok(days) => days,
                Err(message) => {
                    if let Some(ui) = entry_ui.upgrade() {
                        ui.set_operation_busy(false);
                        ui.set_status_message(message.into());
                    }
                    return false;
                }
            };
            let imported = new_entry_file.borrow_mut().new_entry.take();
            let (password, confirmation, credential_file_name) = imported.map_or_else(
                || {
                    (
                        SecretBytes::from_utf8(password.to_string()),
                        SecretBytes::from_utf8(confirmation.to_string()),
                        None,
                    )
                },
                |file| (file.contents, SecretBytes::new(Vec::new()), Some(file.name)),
            );
            let command = BackendCommand::CreateEntry {
                name: name.to_string(),
                username: username.to_string(),
                password,
                confirmation,
                secondary_password: protected
                    .then(|| SecretBytes::from_utf8(secondary_password.to_string())),
                secondary_confirmation: protected
                    .then(|| SecretBytes::from_utf8(secondary_confirmation.to_string())),
                secondary_hint: secondary_hint.to_string(),
                validity_days,
                credential_file_name,
            };
            let sent = entry_commands.send(command).is_ok();
            if !sent {
                publish_ui(
                    entry_ui.clone(),
                    BackendEvent::Fatal {
                        message: "本地安全工作线程已停止；界面数据已经隐藏。".to_owned(),
                    },
                );
            }
            sent
        },
    );

    let edit_request_commands = commands.clone();
    let edit_request_ui = ui.as_weak();
    let edit_request_file = credential_files.clone();
    ui.on_request_edit(move |entry_id| {
        edit_request_file.borrow_mut().edit_entry = None;
        if edit_request_commands
            .send(BackendCommand::RequestEdit {
                entry_id: entry_id.to_string(),
            })
            .is_err()
        {
            publish_ui(
                edit_request_ui.clone(),
                BackendEvent::Fatal {
                    message: "本地安全工作线程已停止；界面数据已经隐藏。".to_owned(),
                },
            );
        }
    });

    let modify_commands = commands.clone();
    let modify_ui = ui.as_weak();
    let edit_entry_file = credential_files.clone();
    ui.on_modify_entry(
        move |entry_id,
              name,
              username,
              password,
              confirmation,
              secondary_password,
              validity_days| {
            let validity_days = match parse_validity_days(&validity_days) {
                Ok(days) => days,
                Err(message) => {
                    if let Some(ui) = modify_ui.upgrade() {
                        ui.set_operation_busy(false);
                        ui.set_status_message(message.into());
                    }
                    return false;
                }
            };
            let imported = edit_entry_file.borrow_mut().edit_entry.take();
            let (replacement_password, confirmation, credential_file_name) = imported.map_or_else(
                || {
                    (
                        (!password.is_empty())
                            .then(|| SecretBytes::from_utf8(password.to_string())),
                        (!confirmation.is_empty())
                            .then(|| SecretBytes::from_utf8(confirmation.to_string())),
                        None,
                    )
                },
                |file| (Some(file.contents), None, Some(file.name)),
            );
            let secondary_password = (!secondary_password.is_empty())
                .then(|| SecretBytes::from_utf8(secondary_password.to_string()));
            let sent = modify_commands
                .send(BackendCommand::ModifyEntry {
                    entry_id: entry_id.to_string(),
                    name: name.to_string(),
                    username: username.to_string(),
                    replacement_password,
                    confirmation,
                    secondary_password,
                    validity_days,
                    credential_file_name,
                })
                .is_ok();
            if !sent {
                publish_ui(
                    modify_ui.clone(),
                    BackendEvent::Fatal {
                        message: "本地安全工作线程已停止；界面数据已经隐藏。".to_owned(),
                    },
                );
            }
            sent
        },
    );

    let delete_request_commands = commands.clone();
    let delete_request_ui = ui.as_weak();
    ui.on_request_delete(move |entry_id| {
        if delete_request_commands
            .send(BackendCommand::RequestDelete {
                entry_id: entry_id.to_string(),
            })
            .is_err()
        {
            publish_ui(
                delete_request_ui.clone(),
                BackendEvent::Fatal {
                    message: "本地安全工作线程已停止；界面数据已经隐藏。".to_owned(),
                },
            );
        }
    });

    let delete_commands = commands.clone();
    let delete_ui = ui.as_weak();
    ui.on_delete_entry(move |entry_id, confirmation_name, secondary_password| {
        let secondary_password = (!secondary_password.is_empty())
            .then(|| SecretBytes::from_utf8(secondary_password.to_string()));
        if delete_commands
            .send(BackendCommand::DeleteEntry {
                entry_id: entry_id.to_string(),
                confirmation_name: confirmation_name.to_string(),
                secondary_password,
            })
            .is_err()
        {
            publish_ui(
                delete_ui.clone(),
                BackendEvent::Fatal {
                    message: "本地安全工作线程已停止；界面数据已经隐藏。".to_owned(),
                },
            );
        }
    });

    let inspect_recovery_commands = commands.clone();
    let inspect_recovery_ui = ui.as_weak();
    ui.on_inspect_recovery(move |current_password, recovery_password| {
        if inspect_recovery_commands
            .send(BackendCommand::InspectRecovery {
                current_password: SecretBytes::from_utf8(current_password.to_string()),
                recovery_password: SecretBytes::from_utf8(recovery_password.to_string()),
            })
            .is_err()
        {
            publish_ui(
                inspect_recovery_ui.clone(),
                BackendEvent::Fatal {
                    message: "本地安全工作线程已停止；界面数据已经隐藏。".to_owned(),
                },
            );
        }
    });

    let confirm_recovery_commands = commands.clone();
    let confirm_recovery_ui = ui.as_weak();
    ui.on_confirm_recovery(move |current_password, recovery_password| {
        if confirm_recovery_commands
            .send(BackendCommand::ConfirmRecovery {
                current_password: SecretBytes::from_utf8(current_password.to_string()),
                recovery_password: SecretBytes::from_utf8(recovery_password.to_string()),
            })
            .is_err()
        {
            publish_ui(
                confirm_recovery_ui.clone(),
                BackendEvent::Fatal {
                    message: "本地安全工作线程已停止；界面数据已经隐藏。".to_owned(),
                },
            );
        }
    });

    let cancel_recovery_commands = commands.clone();
    ui.on_cancel_recovery(move || {
        let _send_result = cancel_recovery_commands.send(BackendCommand::CancelRecovery);
    });

    let visual_commands = commands.clone();
    let visual_ui = ui.as_weak();
    ui.on_save_settings(
        move |dark, red, green, blue, auto_lock_seconds, floating, effects, history_enabled| {
            let accent_rgb = match (u8::try_from(red), u8::try_from(green), u8::try_from(blue)) {
                (Ok(red), Ok(green), Ok(blue)) => [red, green, blue],
                _ => {
                    publish_ui(
                        visual_ui.clone(),
                        BackendEvent::UnlockedOperationFailed {
                            message: "主题颜色超出有效范围，设置未保存。".to_owned(),
                        },
                    );
                    return;
                }
            };
            let Ok(auto_lock_seconds) = u32::try_from(auto_lock_seconds) else {
                publish_ui(
                    visual_ui.clone(),
                    BackendEvent::UnlockedOperationFailed {
                        message: "自动锁定时间无效，设置未保存。".to_owned(),
                    },
                );
                return;
            };
            let update = DesktopSettingsUpdate::new(
                if dark {
                    ThemeModeV1::Dark
                } else {
                    ThemeModeV1::Light
                },
                accent_rgb,
                auto_lock_seconds,
                floating,
                effects,
                history_enabled,
            );
            if visual_commands
                .send(BackendCommand::SaveSettings { update })
                .is_err()
            {
                publish_ui(
                    visual_ui.clone(),
                    BackendEvent::Fatal {
                        message: "本地安全工作线程已停止；界面数据已经隐藏。".to_owned(),
                    },
                );
            }
        },
    );

    let master_commands = commands.clone();
    let master_ui = ui.as_weak();
    ui.on_change_master_password(move |current_password, new_password, confirmation| {
        if master_commands
            .send(BackendCommand::ChangeMasterPassword {
                current_password: SecretBytes::from_utf8(current_password.to_string()),
                new_password: SecretBytes::from_utf8(new_password.to_string()),
                confirmation: SecretBytes::from_utf8(confirmation.to_string()),
            })
            .is_err()
        {
            publish_ui(
                master_ui.clone(),
                BackendEvent::Fatal {
                    message: "本地安全工作线程已停止；界面数据已经隐藏。".to_owned(),
                },
            );
        }
    });

    let search_commands = commands.clone();
    let search_ui = ui.as_weak();
    ui.on_search_entries(move |query| {
        if search_commands
            .send(BackendCommand::SearchEntries {
                query: query.to_string(),
            })
            .is_err()
        {
            publish_ui(
                search_ui.clone(),
                BackendEvent::Fatal {
                    message: "本地安全工作线程已停止；界面数据已经隐藏。".to_owned(),
                },
            );
        }
    });

    let audit_commands = commands.clone();
    let audit_ui = ui.as_weak();
    ui.on_search_audit_events(move |query| {
        if audit_commands
            .send(BackendCommand::SearchAuditEvents {
                query: query.to_string(),
            })
            .is_err()
        {
            publish_ui(
                audit_ui.clone(),
                BackendEvent::Fatal {
                    message: "本地安全工作线程已停止；界面数据已经隐藏。".to_owned(),
                },
            );
        }
    });

    let history_commands = commands.clone();
    let history_ui = ui.as_weak();
    ui.on_request_history(move |entry_id| {
        if history_commands
            .send(BackendCommand::RequestHistory {
                entry_id: entry_id.to_string(),
            })
            .is_err()
        {
            publish_ui(
                history_ui.clone(),
                BackendEvent::Fatal {
                    message: "本地安全工作线程已停止；界面数据已经隐藏。".to_owned(),
                },
            );
        }
    });

    let history_action_commands = commands.clone();
    let history_action_ui = ui.as_weak();
    ui.on_history_action(
        move |action, entry_id, history_id, master_password, secondary_password| {
            let action = match action.as_str() {
                "reveal" => HistoryAction::Reveal,
                "restore" => HistoryAction::Restore,
                "delete" => HistoryAction::Delete,
                "clear" => HistoryAction::Clear,
                _ => {
                    publish_ui(
                        history_action_ui.clone(),
                        BackendEvent::UnlockedOperationFailed {
                            message: "未知的密码历史操作，已拒绝执行。".to_owned(),
                        },
                    );
                    return;
                }
            };
            let secondary_password = (!secondary_password.is_empty())
                .then(|| SecretBytes::from_utf8(secondary_password.to_string()));
            if history_action_commands
                .send(BackendCommand::HistoryAction {
                    action,
                    entry_id: entry_id.to_string(),
                    history_id: history_id.to_string(),
                    master_password: SecretBytes::from_utf8(master_password.to_string()),
                    secondary_password,
                })
                .is_err()
            {
                publish_ui(
                    history_action_ui.clone(),
                    BackendEvent::Fatal {
                        message: "本地安全工作线程已停止；界面数据已经隐藏。".to_owned(),
                    },
                );
            }
        },
    );

    let history_hide_commands = commands.clone();
    ui.on_hide_history_reveal(move || {
        let _send_result = history_hide_commands.send(BackendCommand::HideHistoryReveal);
    });

    let reveal_commands = commands.clone();
    let reveal_ui = ui.as_weak();
    ui.on_request_reveal(move |entry_id| {
        if reveal_commands
            .send(BackendCommand::RequestReveal {
                entry_id: entry_id.to_string(),
            })
            .is_err()
        {
            publish_ui(
                reveal_ui.clone(),
                BackendEvent::Fatal {
                    message: "本地安全工作线程已停止；界面数据已经隐藏。".to_owned(),
                },
            );
        }
    });

    let secondary_commands = commands.clone();
    let secondary_ui = ui.as_weak();
    ui.on_submit_secondary_reveal(move |entry_id, secondary_password| {
        if secondary_commands
            .send(BackendCommand::SubmitSecondaryReveal {
                entry_id: entry_id.to_string(),
                secondary_password: SecretBytes::from_utf8(secondary_password.to_string()),
            })
            .is_err()
        {
            publish_ui(
                secondary_ui.clone(),
                BackendEvent::Fatal {
                    message: "本地安全工作线程已停止；界面数据已经隐藏。".to_owned(),
                },
            );
        }
    });

    let copy_commands = commands.clone();
    let copy_ui = ui.as_weak();
    ui.on_copy_revealed(move |entry_id| {
        if copy_commands
            .send(BackendCommand::CopyRevealed {
                entry_id: entry_id.to_string(),
            })
            .is_err()
        {
            publish_ui(
                copy_ui.clone(),
                BackendEvent::Fatal {
                    message: "本地安全工作线程已停止；界面数据已经隐藏。".to_owned(),
                },
            );
        }
    });

    let hide_commands = commands.clone();
    let hide_ui = ui.as_weak();
    ui.on_hide_revealed(move || {
        if hide_commands.send(BackendCommand::HideRevealed).is_err() {
            publish_ui(
                hide_ui.clone(),
                BackendEvent::Fatal {
                    message: "本地安全工作线程已停止；界面数据已经隐藏。".to_owned(),
                },
            );
        }
    });

    let generator_commands = commands.clone();
    let generator_ui = ui.as_weak();
    ui.on_generate_password(move |length, digits, symbols, first_letter| {
        let Ok(length) = length.trim().parse::<usize>() else {
            publish_ui(
                generator_ui.clone(),
                BackendEvent::UnlockedOperationFailed {
                    message: "密码长度必须是 8 至 128 之间的整数。".to_owned(),
                },
            );
            return;
        };
        if generator_commands
            .send(BackendCommand::GeneratePassword {
                options: DesktopPasswordGenerationOptions::new(
                    length,
                    digits,
                    symbols,
                    first_letter,
                ),
            })
            .is_err()
        {
            publish_ui(
                generator_ui.clone(),
                BackendEvent::Fatal {
                    message: "本地安全工作线程已停止；界面数据已经隐藏。".to_owned(),
                },
            );
        }
    });

    let generated_copy_commands = commands.clone();
    let generated_copy_ui = ui.as_weak();
    ui.on_copy_generated_password(move || {
        if generated_copy_commands
            .send(BackendCommand::CopyGeneratedPassword)
            .is_err()
        {
            publish_ui(
                generated_copy_ui.clone(),
                BackendEvent::Fatal {
                    message: "本地安全工作线程已停止；界面数据已经隐藏。".to_owned(),
                },
            );
        }
    });

    let generated_hide_commands = commands.clone();
    let generated_hide_ui = ui.as_weak();
    ui.on_hide_generated_password(move || {
        if generated_hide_commands
            .send(BackendCommand::HideGeneratedPassword)
            .is_err()
        {
            publish_ui(
                generated_hide_ui.clone(),
                BackendEvent::Fatal {
                    message: "本地安全工作线程已停止；界面数据已经隐藏。".to_owned(),
                },
            );
        }
    });
}

fn connect_quick_panel_commands(
    panel: &QuickPanel,
    commands: &Sender<BackendCommand>,
    quick_activity: &Rc<Cell<Instant>>,
) {
    let send = |command, panel: slint::Weak<QuickPanel>, commands: &Sender<BackendCommand>| {
        if commands.send(command).is_err() {
            publish_quick_panel(
                panel,
                QuickPanelEvent::Failed("本地安全工作线程已停止；临时状态已清理。".to_owned()),
            );
        }
    };

    let search_commands = commands.clone();
    let search_panel = panel.as_weak();
    let search_activity = quick_activity.clone();
    panel.on_search(move |query| {
        search_activity.set(Instant::now());
        send(
            BackendCommand::QuickSearch {
                query: query.to_string(),
            },
            search_panel.clone(),
            &search_commands,
        );
    });

    let local_activity = quick_activity.clone();
    panel.on_activity(move || local_activity.set(Instant::now()));

    let reveal_commands = commands.clone();
    let reveal_panel = panel.as_weak();
    let reveal_activity = quick_activity.clone();
    panel.on_request_reveal(move |entry_id| {
        reveal_activity.set(Instant::now());
        if let Some(panel) = reveal_panel.upgrade() {
            panel.set_busy(true);
        }
        send(
            BackendCommand::QuickRequestReveal {
                entry_id: entry_id.to_string(),
            },
            reveal_panel.clone(),
            &reveal_commands,
        );
    });

    let secondary_commands = commands.clone();
    let secondary_panel = panel.as_weak();
    let secondary_activity = quick_activity.clone();
    panel.on_submit_secondary(move |entry_id, password| {
        secondary_activity.set(Instant::now());
        send(
            BackendCommand::QuickSubmitSecondaryReveal {
                entry_id: entry_id.to_string(),
                secondary_password: SecretBytes::from_utf8(password.to_string()),
            },
            secondary_panel.clone(),
            &secondary_commands,
        );
    });

    let copy_commands = commands.clone();
    let copy_panel = panel.as_weak();
    let copy_activity = quick_activity.clone();
    panel.on_copy_revealed(move |entry_id| {
        copy_activity.set(Instant::now());
        send(
            BackendCommand::QuickCopyRevealed {
                entry_id: entry_id.to_string(),
            },
            copy_panel.clone(),
            &copy_commands,
        );
    });

    let hide_commands = commands.clone();
    let hide_panel = panel.as_weak();
    let hide_activity = quick_activity.clone();
    panel.on_hide_sensitive(move || {
        hide_activity.set(Instant::now());
        send(
            BackendCommand::QuickPanelClosed,
            hide_panel.clone(),
            &hide_commands,
        );
    });

    let modify_commands = commands.clone();
    let modify_panel = panel.as_weak();
    let modify_activity = quick_activity.clone();
    panel.on_save_password(
        move |entry_id, password, confirmation, secondary_password| {
            modify_activity.set(Instant::now());
            send(
                BackendCommand::QuickModifyPassword {
                    entry_id: entry_id.to_string(),
                    replacement_password: SecretBytes::from_utf8(password.to_string()),
                    confirmation: SecretBytes::from_utf8(confirmation.to_string()),
                    secondary_password: (!secondary_password.is_empty())
                        .then(|| SecretBytes::from_utf8(secondary_password.to_string())),
                },
                modify_panel.clone(),
                &modify_commands,
            );
        },
    );
}

fn spawn_backend_worker(
    default_vault_path: PathBuf,
    commands: Receiver<BackendCommand>,
    ui: slint::Weak<AppWindow>,
    quick_panel: slint::Weak<QuickPanel>,
) -> std::io::Result<JoinHandle<()>> {
    thread::Builder::new()
        .name("mmp-secure-backend".to_owned())
        .spawn(move || backend_loop(&default_vault_path, commands, ui, quick_panel))
}

fn backend_loop(
    default_vault_path: &Path,
    commands: Receiver<BackendCommand>,
    ui: slint::Weak<AppWindow>,
    quick_panel: slint::Weak<QuickPanel>,
) {
    let mut runtime = match DesktopSecurityRuntime::start(AuthorizationPolicy::default()) {
        Ok(runtime) => runtime,
        Err(_error) => {
            publish_ui(
                ui,
                BackendEvent::Fatal {
                    message: "Windows 锁屏/休眠安全监听器启动失败，已拒绝解锁。".to_owned(),
                },
            );
            return;
        }
    };
    let mut unlocked = false;
    let mut active_reveal: Option<ActiveReveal> = None;
    let mut active_quick_reveal: Option<ActiveReveal> = None;
    let mut active_history_reveal: Option<Instant> = None;
    let mut active_generated_password: Option<ActiveGeneratedPassword> = None;
    let mut pending_recovery: Option<AuthenticatedRecoveryInspectionV1> = None;
    let mut profiles = match discover_local_profiles(default_vault_path) {
        Ok(profiles) => profiles,
        Err(_error) => {
            publish_ui(
                ui,
                BackendEvent::Fatal {
                    message: "本地账户目录不安全或无法读取；已拒绝选择保险库。".to_owned(),
                },
            );
            return;
        }
    };
    let mut selected_vault_path = default_vault_path.to_path_buf();
    let mut profile_selected = false;
    publish_ui(
        ui.clone(),
        BackendEvent::Ready {
            profiles: profile_data(&profiles),
        },
    );

    loop {
        let vault_path = selected_vault_path.as_path();
        let received = commands.recv_timeout(Duration::from_millis(100));
        if unlocked && !matches!(&received, Ok(BackendCommand::Stop)) {
            if runtime.poll_inactivity_timeout().is_some() {
                active_reveal = None;
                active_quick_reveal = None;
                active_history_reveal = None;
                active_generated_password = None;
                pending_recovery = None;
                unlocked = false;
                publish_ui(
                    ui.clone(),
                    BackendEvent::Locked {
                        vault_exists: vault_path.exists(),
                        message: "已达到无操作自动锁定时间；会话、授权和已显示密码均已清除。"
                            .to_owned(),
                    },
                );
                continue;
            }
            if received.is_ok() && !runtime.record_user_activity() {
                active_reveal = None;
                active_quick_reveal = None;
                active_history_reveal = None;
                active_generated_password = None;
                pending_recovery = None;
                unlocked = false;
                publish_ui(
                    ui.clone(),
                    BackendEvent::Locked {
                        vault_exists: vault_path.exists(),
                        message: "无法刷新自动锁定计时，已安全锁定保险库。".to_owned(),
                    },
                );
                continue;
            }
        }
        if active_generated_password.is_some()
            && matches!(
                &received,
                Ok(command)
                    if !matches!(
                        command,
                        BackendCommand::GeneratePassword { .. }
                            | BackendCommand::CopyGeneratedPassword
                            | BackendCommand::HideGeneratedPassword
                    )
            )
        {
            active_generated_password = None;
            if !matches!(&received, Ok(BackendCommand::Stop)) {
                publish_ui(ui.clone(), BackendEvent::GeneratedPasswordHidden);
            }
        }
        if active_history_reveal.is_some()
            && matches!(
                &received,
                Ok(command)
                    if !matches!(
                        command,
                        BackendCommand::HistoryAction { .. }
                            | BackendCommand::HideHistoryReveal
                    )
            )
        {
            active_history_reveal = None;
            if !matches!(&received, Ok(BackendCommand::Stop)) {
                publish_ui(ui.clone(), BackendEvent::HistoryRevealHidden);
            }
        }
        match received {
            Ok(BackendCommand::SelectProfile { profile_id }) => {
                if unlocked {
                    publish_ui(
                        ui.clone(),
                        BackendEvent::UnlockedOperationFailed {
                            message: "请先锁定当前保险库，再切换本地账户。".to_owned(),
                        },
                    );
                    continue;
                }
                let Some(profile) = profiles.iter().find(|profile| profile.id() == profile_id)
                else {
                    publish_ui(
                        ui.clone(),
                        BackendEvent::OperationFailed {
                            vault_exists: false,
                            message: "所选本地账户不存在或已失效。".to_owned(),
                        },
                    );
                    continue;
                };
                selected_vault_path = profile.vault_path().to_path_buf();
                profile_selected = true;
                publish_ui(ui.clone(), selected_profile_event(profile));
            }
            Ok(BackendCommand::CreateLocalProfile {
                display_name,
                password,
                confirmation,
            }) => {
                if unlocked {
                    publish_ui(
                        ui.clone(),
                        BackendEvent::UnlockedOperationFailed {
                            message: "当前保险库仍处于解锁状态，不能创建另一账户。".to_owned(),
                        },
                    );
                    continue;
                }
                if password.expose_secret() != confirmation.expose_secret() {
                    publish_ui(
                        ui.clone(),
                        BackendEvent::OperationFailed {
                            vault_exists: false,
                            message: "两次输入的文本恢复密码不一致。".to_owned(),
                        },
                    );
                    continue;
                }
                let profile =
                    match create_local_profile(default_vault_path, &display_name, &password) {
                        Ok(profile) => profile,
                        Err(_error) => {
                            publish_ui(
                                ui.clone(),
                                BackendEvent::OperationFailed {
                                    vault_exists: false,
                                    message:
                                        "无法创建本地账户；名称、密码策略、随机源或磁盘写入失败。"
                                            .to_owned(),
                                },
                            );
                            continue;
                        }
                    };
                selected_vault_path = profile.vault_path().to_path_buf();
                profile_selected = true;
                profiles = match discover_local_profiles(default_vault_path) {
                    Ok(profiles) => profiles,
                    Err(_error) => vec![profile.clone()],
                };
                publish_ui(
                    ui.clone(),
                    BackendEvent::ProfilesChanged {
                        profiles: profile_data(&profiles),
                    },
                );
                publish_ui(ui.clone(), selected_profile_event(&profile));
                match unlock_and_collect(&mut runtime, &selected_vault_path, &password) {
                    Ok((revision, entries, settings)) => {
                        unlocked = true;
                        publish_ui(
                            ui.clone(),
                            BackendEvent::Unlocked {
                                revision,
                                entries,
                                message: "独立本地账户已创建并完成认证。".to_owned(),
                            },
                        );
                        publish_ui(
                            ui.clone(),
                            BackendEvent::SettingsApplied {
                                settings,
                                revision: None,
                                message: None,
                            },
                        );
                    }
                    Err(()) => publish_ui(
                        ui.clone(),
                        BackendEvent::OperationFailed {
                            vault_exists: true,
                            message: "账户已创建，但自动解锁失败；请重新选择后输入密码。"
                                .to_owned(),
                        },
                    ),
                }
            }
            Ok(BackendCommand::CreateVault {
                password,
                confirmation,
            }) => {
                if !profile_selected {
                    publish_ui(
                        ui.clone(),
                        BackendEvent::OperationFailed {
                            vault_exists: false,
                            message: "请先选择要创建的本地账户。".to_owned(),
                        },
                    );
                    continue;
                }
                if password.expose_secret() != confirmation.expose_secret() {
                    publish_ui(
                        ui.clone(),
                        BackendEvent::OperationFailed {
                            vault_exists: vault_path.exists(),
                            message: "两次输入的主密码不一致。".to_owned(),
                        },
                    );
                    continue;
                }
                match create_new_vault_v1_at_path(vault_path, &password) {
                    Ok(_report) => match unlock_and_collect(&mut runtime, vault_path, &password) {
                        Ok((revision, entries, settings)) => {
                            unlocked = true;
                            publish_ui(
                                ui.clone(),
                                BackendEvent::Unlocked {
                                    revision,
                                    entries,
                                    message: "保险库已在本机加密创建并完成认证。".to_owned(),
                                },
                            );
                            publish_ui(
                                ui.clone(),
                                BackendEvent::SettingsApplied {
                                    settings,
                                    revision: None,
                                    message: None,
                                },
                            );
                        }
                        Err(()) => publish_ui(
                            ui.clone(),
                            BackendEvent::OperationFailed {
                                vault_exists: true,
                                message: "保险库已创建，但本次自动解锁失败；请重新输入主密码。"
                                    .to_owned(),
                            },
                        ),
                    },
                    Err(error) => publish_ui(
                        ui.clone(),
                        BackendEvent::OperationFailed {
                            vault_exists: vault_path.exists(),
                            message: creation_error_message(&error).to_owned(),
                        },
                    ),
                }
            }
            Ok(BackendCommand::UnlockVault { password }) => {
                if !profile_selected {
                    publish_ui(
                        ui.clone(),
                        BackendEvent::OperationFailed {
                            vault_exists: false,
                            message: "请先选择一个本地账户。".to_owned(),
                        },
                    );
                    continue;
                }
                match unlock_and_collect(&mut runtime, vault_path, &password) {
                    Ok((revision, entries, settings)) => {
                        unlocked = true;
                        publish_ui(
                            ui.clone(),
                            BackendEvent::Unlocked {
                                revision,
                                entries,
                                message: "保险库认证成功。".to_owned(),
                            },
                        );
                        publish_ui(
                            ui.clone(),
                            BackendEvent::SettingsApplied {
                                settings,
                                revision: None,
                                message: None,
                            },
                        );
                    }
                    Err(()) => publish_ui(
                        ui.clone(),
                        BackendEvent::OperationFailed {
                            vault_exists: vault_path.exists(),
                            message: "无法解锁：主密码错误、文件已损坏或安全状态发生变化。"
                                .to_owned(),
                        },
                    ),
                }
            }
            Ok(BackendCommand::UnlockVaultWithPicture { points }) => {
                if !profile_selected {
                    publish_ui(
                        ui.clone(),
                        BackendEvent::OperationFailed {
                            vault_exists: false,
                            message: "请先选择一个本地账户。".to_owned(),
                        },
                    );
                    continue;
                }
                match runtime.unlock_from_picture(vault_path, &points) {
                    Ok(report) => {
                        match collect_unlocked_state(&mut runtime, report.summary().revision()) {
                            Ok((revision, entries, settings)) => {
                                unlocked = true;
                                publish_ui(
                                    ui.clone(),
                                    BackendEvent::Unlocked {
                                        revision,
                                        entries,
                                        message: "图片手势认证成功。".to_owned(),
                                    },
                                );
                                publish_ui(
                                    ui.clone(),
                                    BackendEvent::SettingsApplied {
                                        settings,
                                        revision: None,
                                        message: None,
                                    },
                                );
                            }
                            Err(()) => {
                                let _ = runtime.lock(LockReason::SecurityFailure);
                                unlocked = false;
                                publish_ui(
                                    ui.clone(),
                                    BackendEvent::Locked {
                                        vault_exists: vault_path.exists(),
                                        message:
                                            "图片手势已认证，但读取保险库摘要失败；已安全锁定。"
                                                .to_owned(),
                                    },
                                );
                            }
                        }
                    }
                    Err(error) => publish_ui(
                        ui.clone(),
                        BackendEvent::OperationFailed {
                            vault_exists: vault_path.exists(),
                            message: picture_unlock_error_message(&error).to_owned(),
                        },
                    ),
                }
            }
            Ok(BackendCommand::LockVault) => {
                let _report = runtime.lock(LockReason::Explicit);
                active_reveal = None;
                active_quick_reveal = None;
                active_history_reveal = None;
                active_generated_password = None;
                pending_recovery = None;
                unlocked = false;
                publish_ui(
                    ui.clone(),
                    BackendEvent::Locked {
                        vault_exists: vault_path.exists(),
                        message: "保险库已锁定，认证后的档案名称已从界面清除。".to_owned(),
                    },
                );
            }
            Ok(BackendCommand::CreateEntry {
                name,
                username,
                password,
                confirmation,
                secondary_password,
                secondary_confirmation,
                secondary_hint,
                validity_days,
                credential_file_name,
            }) => {
                hide_active_reveal(&mut runtime, &mut active_reveal, &ui);
                if credential_file_name.is_none()
                    && password.expose_secret() != confirmation.expose_secret()
                {
                    publish_ui(
                        ui.clone(),
                        BackendEvent::UnlockedOperationFailed {
                            message: "两次输入的项目密码不一致。".to_owned(),
                        },
                    );
                    continue;
                }
                let secondary = match (secondary_password, secondary_confirmation) {
                    (Some(password), Some(confirmation)) => {
                        if password.expose_secret() != confirmation.expose_secret() {
                            publish_ui(
                                ui.clone(),
                                BackendEvent::UnlockedOperationFailed {
                                    message: "两次输入的二级密码不一致。".to_owned(),
                                },
                            );
                            continue;
                        }
                        Some(DesktopSecondaryProtection::new(password, secondary_hint))
                    }
                    (None, None) => None,
                    _ => {
                        publish_ui(
                            ui.clone(),
                            BackendEvent::UnlockedOperationFailed {
                                message: "二级密码输入状态不完整。".to_owned(),
                            },
                        );
                        continue;
                    }
                };
                let mut input = DesktopNewEntry::new(name, username, password, secondary)
                    .with_validity_days(validity_days);
                if let Some(file_name) = credential_file_name {
                    input = input.with_credential_file_name(file_name);
                }
                match runtime.create_entry(vault_path, input) {
                    Ok(report) => match runtime.authenticated_entry_summaries() {
                        Ok(summaries) => publish_ui(
                            ui.clone(),
                            BackendEvent::Unlocked {
                                revision: report.summary().revision(),
                                entries: entry_summaries_to_ui(summaries),
                                message: "密码档已加密保存，并写入无密码内容的审计事件。"
                                    .to_owned(),
                            },
                        ),
                        Err(_error) => {
                            unlocked = false;
                            publish_ui(
                                ui.clone(),
                                BackendEvent::Locked {
                                    vault_exists: true,
                                    message: "档案已保存，但安全状态发生变化；保险库已锁定。"
                                        .to_owned(),
                                },
                            );
                        }
                    },
                    Err(error) if entry_creation_error_forces_lock(&error) => {
                        unlocked = false;
                        publish_ui(
                            ui.clone(),
                            BackendEvent::Locked {
                                vault_exists: vault_path.exists(),
                                message: entry_creation_error_message(&error).to_owned(),
                            },
                        );
                    }
                    Err(error) => publish_ui(
                        ui.clone(),
                        BackendEvent::UnlockedOperationFailed {
                            message: entry_creation_error_message(&error).to_owned(),
                        },
                    ),
                }
            }
            Ok(BackendCommand::RequestEdit { entry_id }) => {
                hide_active_reveal(&mut runtime, &mut active_reveal, &ui);
                let Some(entry_id) = parse_entry_id(&entry_id) else {
                    publish_ui(
                        ui.clone(),
                        BackendEvent::UnlockedOperationFailed {
                            message: "密码档标识无效，已拒绝修改。".to_owned(),
                        },
                    );
                    continue;
                };
                match entry_action_prompt(&mut runtime, entry_id) {
                    Ok(prompt) => {
                        let (validity_days, expiry_status) =
                            editable_expiry(prompt.expires_at_unix_millis);
                        publish_ui(
                            ui.clone(),
                            BackendEvent::EditReady {
                                entry_id: opaque_id_text(prompt.entry_id.into_bytes()),
                                name: prompt.name,
                                username: prompt.username,
                                protected_entry: prompt.protected_entry,
                                secondary_hint: prompt.secondary_hint,
                                validity_days,
                                expiry_status,
                                credential_file_name: prompt
                                    .credential_file_name
                                    .unwrap_or_default(),
                            },
                        )
                    }
                    Err(()) => publish_runtime_operation_failure(
                        &runtime,
                        &mut unlocked,
                        vault_path,
                        ui.clone(),
                        "无法准备修改界面；密码档未改变。",
                    ),
                }
            }
            Ok(BackendCommand::RequestDelete { entry_id }) => {
                hide_active_reveal(&mut runtime, &mut active_reveal, &ui);
                let Some(entry_id) = parse_entry_id(&entry_id) else {
                    publish_ui(
                        ui.clone(),
                        BackendEvent::UnlockedOperationFailed {
                            message: "密码档标识无效，已拒绝删除。".to_owned(),
                        },
                    );
                    continue;
                };
                match entry_action_prompt(&mut runtime, entry_id) {
                    Ok(prompt) => publish_ui(
                        ui.clone(),
                        BackendEvent::DeleteReady {
                            entry_id: opaque_id_text(prompt.entry_id.into_bytes()),
                            name: prompt.name,
                            protected_entry: prompt.protected_entry,
                            secondary_hint: prompt.secondary_hint,
                        },
                    ),
                    Err(()) => publish_runtime_operation_failure(
                        &runtime,
                        &mut unlocked,
                        vault_path,
                        ui.clone(),
                        "无法准备删除确认；密码档未改变。",
                    ),
                }
            }
            Ok(BackendCommand::ModifyEntry {
                entry_id,
                name,
                username,
                replacement_password,
                confirmation,
                secondary_password,
                validity_days,
                credential_file_name,
            }) => {
                hide_active_reveal(&mut runtime, &mut active_reveal, &ui);
                let passwords_match = if credential_file_name.is_some() {
                    replacement_password.is_some()
                } else {
                    match (&replacement_password, &confirmation) {
                        (None, None) => true,
                        (Some(password), Some(confirmation)) => {
                            password.expose_secret() == confirmation.expose_secret()
                        }
                        _ => false,
                    }
                };
                if !passwords_match {
                    publish_ui(
                        ui.clone(),
                        BackendEvent::UnlockedOperationFailed {
                            message: "两次输入的新密码不一致。".to_owned(),
                        },
                    );
                    continue;
                }
                let Some(entry_id) = parse_entry_id(&entry_id) else {
                    publish_ui(
                        ui.clone(),
                        BackendEvent::UnlockedOperationFailed {
                            message: "密码档标识无效，已拒绝修改。".to_owned(),
                        },
                    );
                    continue;
                };
                let mut update = DesktopEntryUpdate::new(
                    entry_id,
                    name,
                    username,
                    replacement_password,
                    secondary_password,
                )
                .with_validity_days(validity_days);
                if let Some(file_name) = credential_file_name {
                    update = update.with_credential_file_name(file_name);
                }
                match runtime.modify_entry(vault_path, update) {
                    Ok(report) => match runtime.authenticated_entry_summaries() {
                        Ok(summaries) => publish_ui(
                            ui.clone(),
                            BackendEvent::Unlocked {
                                revision: report.summary().revision(),
                                entries: entry_summaries_to_ui(summaries),
                                message: "密码档已加密修改，并写入无密码内容的审计事件。"
                                    .to_owned(),
                            },
                        ),
                        Err(_error) => {
                            unlocked = false;
                            publish_ui(
                                ui.clone(),
                                BackendEvent::Locked {
                                    vault_exists: true,
                                    message: "档案已修改，但安全状态发生变化；保险库已锁定。"
                                        .to_owned(),
                                },
                            );
                        }
                    },
                    Err(error) if entry_modification_error_forces_lock(&error) => {
                        unlocked = false;
                        publish_ui(
                            ui.clone(),
                            BackendEvent::Locked {
                                vault_exists: vault_path.exists(),
                                message: entry_modification_error_message(&error).to_owned(),
                            },
                        );
                    }
                    Err(error) => publish_ui(
                        ui.clone(),
                        BackendEvent::UnlockedOperationFailed {
                            message: entry_modification_error_message(&error).to_owned(),
                        },
                    ),
                }
            }
            Ok(BackendCommand::DeleteEntry {
                entry_id,
                confirmation_name,
                secondary_password,
            }) => {
                hide_active_reveal(&mut runtime, &mut active_reveal, &ui);
                let Some(entry_id) = parse_entry_id(&entry_id) else {
                    publish_ui(
                        ui.clone(),
                        BackendEvent::UnlockedOperationFailed {
                            message: "密码档标识无效，已拒绝删除。".to_owned(),
                        },
                    );
                    continue;
                };
                match runtime.delete_entry(
                    vault_path,
                    entry_id,
                    &confirmation_name,
                    secondary_password,
                ) {
                    Ok(report) => match runtime.authenticated_entry_summaries() {
                        Ok(summaries) => publish_ui(
                            ui.clone(),
                            BackendEvent::Unlocked {
                                revision: report.summary().revision(),
                                entries: entry_summaries_to_ui(summaries),
                                message: "密码档已执行密码学删除并记录审计；恢复副本仍可能包含删除前版本。"
                                    .to_owned(),
                            },
                        ),
                        Err(_error) => {
                            unlocked = false;
                            publish_ui(
                                ui.clone(),
                                BackendEvent::Locked {
                                    vault_exists: true,
                                    message: "档案已删除，但安全状态发生变化；保险库已锁定。"
                                        .to_owned(),
                                },
                            );
                        }
                    },
                    Err(error) if entry_deletion_error_forces_lock(&error) => {
                        unlocked = false;
                        publish_ui(
                            ui.clone(),
                            BackendEvent::Locked {
                                vault_exists: vault_path.exists(),
                                message: entry_deletion_error_message(&error).to_owned(),
                            },
                        );
                    }
                    Err(error) => publish_ui(
                        ui.clone(),
                        BackendEvent::UnlockedOperationFailed {
                            message: entry_deletion_error_message(&error).to_owned(),
                        },
                    ),
                }
            }
            Ok(BackendCommand::InspectRecovery {
                current_password,
                recovery_password,
            }) => {
                hide_active_reveal(&mut runtime, &mut active_reveal, &ui);
                pending_recovery = None;
                match runtime.inspect_recovery(vault_path, &current_password, &recovery_password) {
                    Ok(inspection) => {
                        let event = BackendEvent::RecoveryReady {
                            current_revision: inspection.current_revision(),
                            recovery_revision: inspection.recovery_revision(),
                            current_entry_count: inspection.current_entry_count(),
                            recovery_entry_count: inspection.recovery_entry_count(),
                            current_modified: format_system_time(inspection.current_modified()),
                            recovery_modified: format_system_time(inspection.recovery_modified()),
                            relation: recovery_relation_text(inspection.revision_relation())
                                .to_owned(),
                        };
                        pending_recovery = Some(inspection);
                        publish_ui(ui.clone(), event);
                    }
                    Err(error) => publish_runtime_operation_failure(
                        &runtime,
                        &mut unlocked,
                        vault_path,
                        ui.clone(),
                        recovery_inspection_error_message(&error),
                    ),
                }
            }
            Ok(BackendCommand::ConfirmRecovery {
                current_password,
                recovery_password,
            }) => {
                hide_active_reveal(&mut runtime, &mut active_reveal, &ui);
                let Some(inspection) = pending_recovery.take() else {
                    publish_ui(
                        ui.clone(),
                        BackendEvent::UnlockedOperationFailed {
                            message: "恢复检查已经失效，请重新检查 recovery。".to_owned(),
                        },
                    );
                    continue;
                };
                match runtime.restore_recovery(inspection, &current_password, &recovery_password) {
                    Ok(report) => {
                        unlocked = false;
                        publish_ui(
                            ui.clone(),
                            BackendEvent::Locked {
                                vault_exists: true,
                                message: format!(
                                    "已把 recovery revision {} 的内容恢复为新 revision {}；恢复后已安全锁定，请重新解锁核对。",
                                    report.selected_recovery_revision,
                                    report.persistence.committed_revision,
                                ),
                            },
                        );
                    }
                    Err(error) => publish_runtime_operation_failure(
                        &runtime,
                        &mut unlocked,
                        vault_path,
                        ui.clone(),
                        recovery_restore_error_message(&error),
                    ),
                }
            }
            Ok(BackendCommand::CancelRecovery) => {
                pending_recovery = None;
            }
            Ok(BackendCommand::SaveSettings { update }) => {
                hide_active_reveal(&mut runtime, &mut active_reveal, &ui);
                match runtime.change_settings(vault_path, update) {
                    Ok(report) => match runtime.authenticated_settings() {
                        Ok(settings) => publish_ui(
                            ui.clone(),
                            BackendEvent::SettingsApplied {
                                settings,
                                revision: Some(report.summary().revision()),
                                message: Some(
                                    "外观设置已加密保存，并写入无设置值的审计事件。".to_owned(),
                                ),
                            },
                        ),
                        Err(_error) => {
                            unlocked = false;
                            publish_ui(
                                ui.clone(),
                                BackendEvent::Locked {
                                    vault_exists: true,
                                    message: "设置已保存，但安全状态发生变化；保险库已锁定。"
                                        .to_owned(),
                                },
                            );
                        }
                    },
                    Err(error) => publish_runtime_operation_failure(
                        &runtime,
                        &mut unlocked,
                        vault_path,
                        ui.clone(),
                        settings_change_error_message(&error),
                    ),
                }
            }
            Ok(BackendCommand::ChangeMasterPassword {
                current_password,
                new_password,
                confirmation,
            }) => {
                hide_active_reveal(&mut runtime, &mut active_reveal, &ui);
                if new_password.expose_secret() != confirmation.expose_secret() {
                    publish_ui(
                        ui.clone(),
                        BackendEvent::UnlockedOperationFailed {
                            message: "两次输入的新主密码不一致。".to_owned(),
                        },
                    );
                    continue;
                }
                match runtime.change_master_password(vault_path, &current_password, &new_password) {
                    Ok(report) => {
                        unlocked = false;
                        pending_recovery = None;
                        let picture_removed = picture_unlock_sidecar_path_for_vault(vault_path)
                            .is_none_or(|sidecar_path| match fs::remove_file(sidecar_path) {
                                Ok(()) => true,
                                Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
                                Err(_) => false,
                            });
                        if picture_removed {
                            publish_ui(ui.clone(), BackendEvent::PictureUnlockUnavailable);
                            publish_ui(
                                ui.clone(),
                                BackendEvent::ProfilesChanged {
                                    profiles: profile_data(&profiles),
                                },
                            );
                        }
                        publish_ui(
                            ui.clone(),
                            BackendEvent::Locked {
                                vault_exists: true,
                                message: format!(
                                    "主密码已修改，revision {} 已安全锁定；请使用新主密码重新解锁。recovery revision {} 仍使用旧主密码。{}",
                                    report.committed_revision(),
                                    report.recovery_revision(),
                                    if picture_removed {
                                        "图片便捷解锁已停用，请解锁后重新设置。"
                                    } else {
                                        "旧图片包装无法解锁新版本，但自动清理失败；请用文本密码进入后重新设置。"
                                    },
                                ),
                            },
                        );
                    }
                    Err(error) => publish_runtime_operation_failure(
                        &runtime,
                        &mut unlocked,
                        vault_path,
                        ui.clone(),
                        master_password_change_error_message(&error),
                    ),
                }
            }
            Ok(BackendCommand::ConfigurePictureUnlock {
                image_path,
                points,
                current_password,
            }) => {
                if !unlocked {
                    continue;
                }
                match runtime.configure_picture_unlock(
                    vault_path,
                    &image_path,
                    &points,
                    &current_password,
                ) {
                    Ok(report) => {
                        publish_ui(
                            ui.clone(),
                            BackendEvent::PictureUnlockConfigured {
                                image_path: report.image_path().to_path_buf(),
                            },
                        );
                        publish_ui(
                            ui.clone(),
                            BackendEvent::ProfilesChanged {
                                profiles: profile_data(&profiles),
                            },
                        );
                    }
                    Err(error) => publish_runtime_operation_failure(
                        &runtime,
                        &mut unlocked,
                        vault_path,
                        ui.clone(),
                        picture_configuration_error_message(&error),
                    ),
                }
            }
            Ok(BackendCommand::SearchEntries { query }) => {
                hide_active_reveal(&mut runtime, &mut active_reveal, &ui);
                if unlocked {
                    match runtime.search_entry_summaries(&query) {
                        Ok(summaries) => publish_ui(
                            ui.clone(),
                            BackendEvent::SearchResults {
                                entries: entry_summaries_to_ui(summaries),
                            },
                        ),
                        Err(_error) => {
                            unlocked = false;
                            publish_ui(
                                ui.clone(),
                                BackendEvent::Locked {
                                    vault_exists: vault_path.exists(),
                                    message: "搜索期间安全状态发生变化，保险库已锁定。".to_owned(),
                                },
                            );
                        }
                    }
                }
            }
            Ok(BackendCommand::SearchAuditEvents { query }) => {
                if !unlocked {
                    continue;
                }
                hide_active_reveal(&mut runtime, &mut active_reveal, &ui);
                match runtime.authenticated_audit_event_summaries(&query) {
                    Ok(summaries) => publish_ui(
                        ui.clone(),
                        BackendEvent::AuditResults {
                            events: audit_summaries_to_ui(summaries),
                        },
                    ),
                    Err(_error) => publish_runtime_operation_failure(
                        &runtime,
                        &mut unlocked,
                        vault_path,
                        ui.clone(),
                        "无法读取审计日志；查询可能过长，或安全状态已经变化。",
                    ),
                }
            }
            Ok(BackendCommand::RequestHistory { entry_id }) => {
                if !unlocked {
                    continue;
                }
                hide_active_reveal(&mut runtime, &mut active_reveal, &ui);
                active_history_reveal = None;
                publish_ui(ui.clone(), BackendEvent::HistoryRevealHidden);
                let Some(entry_id) = parse_entry_id(&entry_id) else {
                    publish_ui(
                        ui.clone(),
                        BackendEvent::UnlockedOperationFailed {
                            message: "密码档标识无效，已拒绝读取历史。".to_owned(),
                        },
                    );
                    continue;
                };
                match load_history_view(&mut runtime, entry_id) {
                    Ok((prompt, histories)) => publish_ui(
                        ui.clone(),
                        BackendEvent::HistoryReady {
                            entry_id: opaque_id_text(entry_id.into_bytes()),
                            name: prompt.name,
                            protected_entry: prompt.protected_entry,
                            secondary_hint: prompt.secondary_hint,
                            histories,
                            revision: None,
                            message: "密码历史元数据已读取；查看内容需要重新验证主密码。"
                                .to_owned(),
                        },
                    ),
                    Err(()) => publish_runtime_operation_failure(
                        &runtime,
                        &mut unlocked,
                        vault_path,
                        ui.clone(),
                        "无法读取密码历史；安全状态可能已经变化。",
                    ),
                }
            }
            Ok(BackendCommand::HistoryAction {
                action,
                entry_id,
                history_id,
                master_password,
                secondary_password,
            }) => {
                if !unlocked {
                    continue;
                }
                let Some(entry_id) = parse_entry_id(&entry_id) else {
                    publish_ui(
                        ui.clone(),
                        BackendEvent::UnlockedOperationFailed {
                            message: "密码档标识无效，已拒绝历史操作。".to_owned(),
                        },
                    );
                    continue;
                };
                let action = match (action, parse_history_id(&history_id)) {
                    (HistoryAction::Reveal, Some(history_id)) => {
                        ValidatedHistoryAction::Reveal(history_id)
                    }
                    (HistoryAction::Restore, Some(history_id)) => {
                        ValidatedHistoryAction::Restore(history_id)
                    }
                    (HistoryAction::Delete, Some(history_id)) => {
                        ValidatedHistoryAction::Delete(history_id)
                    }
                    (HistoryAction::Clear, _) => ValidatedHistoryAction::Clear,
                    _ => {
                        publish_ui(
                            ui.clone(),
                            BackendEvent::UnlockedOperationFailed {
                                message: "密码历史标识无效，已拒绝操作。".to_owned(),
                            },
                        );
                        continue;
                    }
                };
                active_history_reveal = None;
                publish_ui(ui.clone(), BackendEvent::HistoryRevealHidden);
                match action {
                    ValidatedHistoryAction::Reveal(history_id) => {
                        let result = runtime.reveal_history_password(
                            entry_id,
                            history_id,
                            &master_password,
                            secondary_password.as_ref(),
                        );
                        match result {
                            Ok(secret) => {
                                match String::from_utf8(secret.password().expose_secret().to_vec())
                                {
                                    Ok(password) => {
                                        active_history_reveal =
                                            Some(Instant::now() + REVEAL_LEASE_LIFETIME);
                                        publish_ui(
                                            ui.clone(),
                                            BackendEvent::HistoryRevealed {
                                                history_id: opaque_id_text(history_id.into_bytes()),
                                                password,
                                            },
                                        );
                                    }
                                    Err(_error) => publish_ui(
                                        ui.clone(),
                                        BackendEvent::UnlockedOperationFailed {
                                            message: "历史密码不是有效文本，已拒绝显示。"
                                                .to_owned(),
                                        },
                                    ),
                                }
                            }
                            Err(_error) => publish_runtime_operation_failure(
                                &runtime,
                                &mut unlocked,
                                vault_path,
                                ui.clone(),
                                "验证失败：主密码或二级密码不正确，历史密码未显示。",
                            ),
                        }
                    }
                    ValidatedHistoryAction::Restore(_)
                    | ValidatedHistoryAction::Delete(_)
                    | ValidatedHistoryAction::Clear => {
                        let result = match action {
                            ValidatedHistoryAction::Restore(history_id) => runtime
                                .restore_entry_history(
                                    vault_path,
                                    entry_id,
                                    history_id,
                                    &master_password,
                                    secondary_password,
                                ),
                            ValidatedHistoryAction::Delete(history_id) => runtime
                                .prune_entry_history(
                                    vault_path,
                                    entry_id,
                                    HistoryPruneSelectionV1::One(history_id),
                                    &master_password,
                                    secondary_password,
                                ),
                            ValidatedHistoryAction::Clear => runtime.prune_entry_history(
                                vault_path,
                                entry_id,
                                HistoryPruneSelectionV1::All,
                                &master_password,
                                secondary_password,
                            ),
                            ValidatedHistoryAction::Reveal(_) => unreachable!(),
                        };
                        match result {
                            Ok(report) => match load_history_view(&mut runtime, entry_id) {
                                Ok((prompt, histories)) => publish_ui(
                                    ui.clone(),
                                    BackendEvent::HistoryReady {
                                        entry_id: opaque_id_text(entry_id.into_bytes()),
                                        name: prompt.name,
                                        protected_entry: prompt.protected_entry,
                                        secondary_hint: prompt.secondary_hint,
                                        histories,
                                        revision: Some(report.summary().revision()),
                                        message: match action {
                                            ValidatedHistoryAction::Restore(_) => {
                                                "历史密码已恢复为当前密码，并写入审计记录。"
                                            }
                                            ValidatedHistoryAction::Delete(_) => {
                                                "所选历史密文已删除，并写入审计记录。"
                                            }
                                            ValidatedHistoryAction::Clear => {
                                                "全部历史密文已删除，并写入审计记录。"
                                            }
                                            ValidatedHistoryAction::Reveal(_) => unreachable!(),
                                        }
                                        .to_owned(),
                                    },
                                ),
                                Err(()) => publish_runtime_operation_failure(
                                    &runtime,
                                    &mut unlocked,
                                    vault_path,
                                    ui.clone(),
                                    "操作已提交，但无法刷新历史列表。",
                                ),
                            },
                            Err(error) if entry_modification_error_forces_lock(&error) => {
                                unlocked = false;
                                publish_ui(
                                    ui.clone(),
                                    BackendEvent::Locked {
                                        vault_exists: vault_path.exists(),
                                        message: entry_modification_error_message(&error)
                                            .to_owned(),
                                    },
                                );
                            }
                            Err(_error) => publish_ui(
                                ui.clone(),
                                BackendEvent::UnlockedOperationFailed {
                                    message: "历史操作被拒绝：主密码或二级密码可能不正确。"
                                        .to_owned(),
                                },
                            ),
                        }
                    }
                }
            }
            Ok(BackendCommand::HideHistoryReveal) => {
                if active_history_reveal.take().is_some() {
                    publish_ui(ui.clone(), BackendEvent::HistoryRevealHidden);
                }
            }
            Ok(BackendCommand::QuickSearch { query }) => {
                hide_active_quick_reveal(&mut runtime, &mut active_quick_reveal, &quick_panel);
                if !unlocked {
                    publish_quick_panel(
                        quick_panel.clone(),
                        QuickPanelEvent::Failed("保险库已锁定；请在主界面解锁。".to_owned()),
                    );
                    continue;
                }
                match runtime.search_entry_summaries(&query) {
                    Ok(summaries) => publish_quick_panel(
                        quick_panel.clone(),
                        QuickPanelEvent::SearchResults(entry_summaries_to_ui(summaries)),
                    ),
                    Err(_error) => publish_quick_operation_failure(
                        &runtime,
                        &mut unlocked,
                        vault_path,
                        &ui,
                        &quick_panel,
                        "快速搜索失败，或安全状态已经变化。",
                    ),
                }
            }
            Ok(BackendCommand::QuickRequestReveal { entry_id }) => {
                hide_active_quick_reveal(&mut runtime, &mut active_quick_reveal, &quick_panel);
                if !unlocked {
                    publish_quick_panel(
                        quick_panel.clone(),
                        QuickPanelEvent::Failed("保险库已锁定；密码未显示。".to_owned()),
                    );
                    continue;
                }
                let Some(entry_id) = parse_entry_id(&entry_id) else {
                    publish_quick_panel(
                        quick_panel.clone(),
                        QuickPanelEvent::Failed("密码档标识无效，已拒绝查看。".to_owned()),
                    );
                    continue;
                };
                match runtime.secondary_password_challenge(entry_id) {
                    Ok(challenge) => publish_quick_panel(
                        quick_panel.clone(),
                        QuickPanelEvent::SecondaryChallenge {
                            hint: challenge.hint().to_owned(),
                        },
                    ),
                    Err(DesktopSecondaryChallengeError::Application(
                        SecondaryPasswordChallengeError::SecondaryPasswordNotRequired,
                    )) => match reveal_standard_entry(
                        &mut runtime,
                        entry_id,
                        AuthorizationSource::QuickPanel,
                    ) {
                        Ok(reveal) => {
                            active_quick_reveal = Some(reveal.active);
                            publish_quick_panel(
                                quick_panel.clone(),
                                QuickPanelEvent::Revealed {
                                    entry_id: opaque_id_text(entry_id.into_bytes()),
                                    password: reveal.password,
                                },
                            );
                        }
                        Err(()) => publish_quick_operation_failure(
                            &runtime,
                            &mut unlocked,
                            vault_path,
                            &ui,
                            &quick_panel,
                            "无法授权查看；租约已撤销。",
                        ),
                    },
                    Err(_error) => publish_quick_operation_failure(
                        &runtime,
                        &mut unlocked,
                        vault_path,
                        &ui,
                        &quick_panel,
                        "无法读取二级验证要求；密码未显示。",
                    ),
                }
            }
            Ok(BackendCommand::QuickSubmitSecondaryReveal {
                entry_id,
                secondary_password,
            }) => {
                hide_active_quick_reveal(&mut runtime, &mut active_quick_reveal, &quick_panel);
                if !unlocked {
                    publish_quick_panel(
                        quick_panel.clone(),
                        QuickPanelEvent::Failed("保险库已锁定；密码未显示。".to_owned()),
                    );
                    continue;
                }
                let Some(entry_id) = parse_entry_id(&entry_id) else {
                    publish_quick_panel(
                        quick_panel.clone(),
                        QuickPanelEvent::Failed("密码档标识无效，已拒绝验证。".to_owned()),
                    );
                    continue;
                };
                match reveal_secondary_entry(
                    &mut runtime,
                    entry_id,
                    &secondary_password,
                    AuthorizationSource::QuickPanel,
                ) {
                    Ok(reveal) => {
                        active_quick_reveal = Some(reveal.active);
                        publish_quick_panel(
                            quick_panel.clone(),
                            QuickPanelEvent::Revealed {
                                entry_id: opaque_id_text(entry_id.into_bytes()),
                                password: reveal.password,
                            },
                        );
                    }
                    Err(()) => publish_quick_operation_failure(
                        &runtime,
                        &mut unlocked,
                        vault_path,
                        &ui,
                        &quick_panel,
                        "二级密码错误，或安全状态已经变化；密码未显示。",
                    ),
                }
            }
            Ok(BackendCommand::QuickCopyRevealed { entry_id }) => {
                if !unlocked {
                    publish_quick_panel(
                        quick_panel.clone(),
                        QuickPanelEvent::Failed("保险库已锁定；未复制任何内容。".to_owned()),
                    );
                    continue;
                }
                let Some(entry_id) = parse_entry_id(&entry_id) else {
                    publish_quick_panel(
                        quick_panel.clone(),
                        QuickPanelEvent::Failed("密码档标识无效，已拒绝复制。".to_owned()),
                    );
                    continue;
                };
                let lease_id = active_quick_reveal
                    .filter(|reveal| {
                        reveal.entry_id == entry_id && Instant::now() < reveal.expires_at
                    })
                    .map(|reveal| reveal.lease_id);
                let Some(lease_id) = lease_id else {
                    hide_active_quick_reveal(&mut runtime, &mut active_quick_reveal, &quick_panel);
                    publish_quick_panel(
                        quick_panel.clone(),
                        QuickPanelEvent::Failed("请先查看密码；查看授权仅保留 10 秒。".to_owned()),
                    );
                    continue;
                };
                match runtime.copy_entry_password_with_lease(lease_id, entry_id) {
                    Ok(receipt) => publish_quick_panel(
                        quick_panel.clone(),
                        QuickPanelEvent::Copied {
                            clear_after_seconds: receipt.clear_after().as_secs(),
                        },
                    ),
                    Err(_error) => {
                        hide_active_quick_reveal(
                            &mut runtime,
                            &mut active_quick_reveal,
                            &quick_panel,
                        );
                        publish_quick_operation_failure(
                            &runtime,
                            &mut unlocked,
                            vault_path,
                            &ui,
                            &quick_panel,
                            "复制失败；查看授权已撤销。",
                        );
                    }
                }
            }
            Ok(BackendCommand::QuickModifyPassword {
                entry_id,
                replacement_password,
                confirmation,
                secondary_password,
            }) => {
                hide_active_reveal(&mut runtime, &mut active_reveal, &ui);
                hide_active_quick_reveal(&mut runtime, &mut active_quick_reveal, &quick_panel);
                if !unlocked {
                    publish_quick_panel(
                        quick_panel.clone(),
                        QuickPanelEvent::Failed("保险库已锁定；密码未修改。".to_owned()),
                    );
                    continue;
                }
                if replacement_password.expose_secret().is_empty()
                    || replacement_password.expose_secret() != confirmation.expose_secret()
                {
                    publish_quick_panel(
                        quick_panel.clone(),
                        QuickPanelEvent::Failed("新密码为空或两次输入不一致。".to_owned()),
                    );
                    continue;
                }
                let Some(entry_id) = parse_entry_id(&entry_id) else {
                    publish_quick_panel(
                        quick_panel.clone(),
                        QuickPanelEvent::Failed("密码档标识无效，已拒绝修改。".to_owned()),
                    );
                    continue;
                };
                let prompt = match entry_action_prompt(&mut runtime, entry_id) {
                    Ok(prompt) => prompt,
                    Err(()) => {
                        publish_quick_operation_failure(
                            &runtime,
                            &mut unlocked,
                            vault_path,
                            &ui,
                            &quick_panel,
                            "无法认证密码档元数据；密码未修改。",
                        );
                        continue;
                    }
                };
                let update = DesktopEntryUpdate::new(
                    entry_id,
                    prompt.name,
                    prompt.username,
                    Some(replacement_password),
                    secondary_password,
                );
                match runtime.modify_entry(vault_path, update) {
                    Ok(report) => match runtime.authenticated_entry_summaries() {
                        Ok(summaries) => {
                            let entries = entry_summaries_to_ui(summaries);
                            publish_ui(
                                ui.clone(),
                                BackendEvent::Unlocked {
                                    revision: report.summary().revision(),
                                    entries,
                                    message: "密码已从快速面板加密修改，并写入审计与历史。"
                                        .to_owned(),
                                },
                            );
                            publish_quick_panel(quick_panel.clone(), QuickPanelEvent::Saved);
                        }
                        Err(_error) => {
                            unlocked = false;
                            publish_ui(
                                ui.clone(),
                                BackendEvent::Locked {
                                    vault_exists: true,
                                    message: "密码已修改，但安全状态发生变化；保险库已锁定。"
                                        .to_owned(),
                                },
                            );
                        }
                    },
                    Err(error) if entry_modification_error_forces_lock(&error) => {
                        unlocked = false;
                        publish_ui(
                            ui.clone(),
                            BackendEvent::Locked {
                                vault_exists: vault_path.exists(),
                                message: entry_modification_error_message(&error).to_owned(),
                            },
                        );
                    }
                    Err(error) => publish_quick_panel(
                        quick_panel.clone(),
                        QuickPanelEvent::Failed(
                            entry_modification_error_message(&error).to_owned(),
                        ),
                    ),
                }
            }
            Ok(BackendCommand::QuickPanelClosed) => {
                active_quick_reveal = None;
                let _revoked = runtime.revoke_authorization_source(AuthorizationSource::QuickPanel);
                publish_quick_panel(quick_panel.clone(), QuickPanelEvent::RevealHidden);
            }
            Ok(BackendCommand::RequestReveal { entry_id }) => {
                if !unlocked {
                    continue;
                }
                hide_active_reveal(&mut runtime, &mut active_reveal, &ui);
                let Some(entry_id) = parse_entry_id(&entry_id) else {
                    publish_ui(
                        ui.clone(),
                        BackendEvent::UnlockedOperationFailed {
                            message: "密码档标识无效，已拒绝查看。".to_owned(),
                        },
                    );
                    continue;
                };

                match runtime.secondary_password_challenge(entry_id) {
                    Ok(challenge) => publish_ui(
                        ui.clone(),
                        BackendEvent::SecondaryChallenge {
                            entry_id: opaque_id_text(challenge.entry_id().into_bytes()),
                            name: challenge.name().to_owned(),
                            hint: challenge.hint().to_owned(),
                        },
                    ),
                    Err(DesktopSecondaryChallengeError::Application(
                        SecondaryPasswordChallengeError::SecondaryPasswordNotRequired,
                    )) => match reveal_standard_entry(
                        &mut runtime,
                        entry_id,
                        AuthorizationSource::MainWindow,
                    ) {
                        Ok(reveal) => {
                            active_reveal = Some(reveal.active);
                            publish_ui(
                                ui.clone(),
                                BackendEvent::Revealed {
                                    entry_id: opaque_id_text(entry_id.into_bytes()),
                                    password: reveal.password,
                                    credential_file_name: reveal.credential_file_name,
                                },
                            );
                        }
                        Err(()) => publish_runtime_operation_failure(
                            &runtime,
                            &mut unlocked,
                            vault_path,
                            ui.clone(),
                            "无法授权查看；租约已撤销。",
                        ),
                    },
                    Err(_error) => publish_runtime_operation_failure(
                        &runtime,
                        &mut unlocked,
                        vault_path,
                        ui.clone(),
                        "无法读取二级验证要求；密码档未显示。",
                    ),
                }
            }
            Ok(BackendCommand::SubmitSecondaryReveal {
                entry_id,
                secondary_password,
            }) => {
                if !unlocked {
                    continue;
                }
                hide_active_reveal(&mut runtime, &mut active_reveal, &ui);
                let Some(entry_id) = parse_entry_id(&entry_id) else {
                    publish_ui(
                        ui.clone(),
                        BackendEvent::UnlockedOperationFailed {
                            message: "密码档标识无效，已拒绝验证。".to_owned(),
                        },
                    );
                    continue;
                };
                match reveal_secondary_entry(
                    &mut runtime,
                    entry_id,
                    &secondary_password,
                    AuthorizationSource::MainWindow,
                ) {
                    Ok(reveal) => {
                        active_reveal = Some(reveal.active);
                        publish_ui(
                            ui.clone(),
                            BackendEvent::Revealed {
                                entry_id: opaque_id_text(entry_id.into_bytes()),
                                password: reveal.password,
                                credential_file_name: reveal.credential_file_name,
                            },
                        );
                    }
                    Err(()) => publish_runtime_operation_failure(
                        &runtime,
                        &mut unlocked,
                        vault_path,
                        ui.clone(),
                        "二级密码错误，或安全状态已经变化；密码档未显示。",
                    ),
                }
            }
            Ok(BackendCommand::CopyRevealed { entry_id }) => {
                if !unlocked {
                    continue;
                }
                let Some(entry_id) = parse_entry_id(&entry_id) else {
                    publish_ui(
                        ui.clone(),
                        BackendEvent::UnlockedOperationFailed {
                            message: "密码档标识无效，已拒绝复制。".to_owned(),
                        },
                    );
                    continue;
                };
                let lease_id = active_reveal
                    .filter(|reveal| {
                        reveal.entry_id == entry_id && Instant::now() < reveal.expires_at
                    })
                    .map(|reveal| reveal.lease_id);
                let Some(lease_id) = lease_id else {
                    hide_active_reveal(&mut runtime, &mut active_reveal, &ui);
                    publish_ui(
                        ui.clone(),
                        BackendEvent::UnlockedOperationFailed {
                            message: "请先查看密码；查看授权仅保留 10 秒。".to_owned(),
                        },
                    );
                    continue;
                };
                match runtime.copy_entry_password_with_lease(lease_id, entry_id) {
                    Ok(receipt) => publish_ui(
                        ui.clone(),
                        BackendEvent::Copied {
                            clear_after_seconds: receipt.clear_after().as_secs(),
                        },
                    ),
                    Err(_error) => {
                        hide_active_reveal(&mut runtime, &mut active_reveal, &ui);
                        publish_runtime_operation_failure(
                            &runtime,
                            &mut unlocked,
                            vault_path,
                            ui.clone(),
                            "复制失败；查看授权已撤销，剪贴板不会保留本次内容。",
                        );
                    }
                }
            }
            Ok(BackendCommand::HideRevealed) => {
                hide_active_reveal(&mut runtime, &mut active_reveal, &ui);
            }
            Ok(BackendCommand::GeneratePassword { options }) => {
                if !unlocked {
                    continue;
                }
                hide_active_reveal(&mut runtime, &mut active_reveal, &ui);
                if active_generated_password.take().is_some() {
                    publish_ui(ui.clone(), BackendEvent::GeneratedPasswordHidden);
                }
                match runtime.generate_password(options) {
                    Ok(password) => {
                        let display = String::from_utf8(password.expose_secret().to_vec())
                            .unwrap_or_else(|_| String::new());
                        if display.is_empty() {
                            publish_ui(
                                ui.clone(),
                                BackendEvent::UnlockedOperationFailed {
                                    message: "生成结果无法安全显示，已立即清除。".to_owned(),
                                },
                            );
                            continue;
                        }
                        active_generated_password = Some(ActiveGeneratedPassword {
                            password,
                            expires_at: Instant::now() + GENERATED_PASSWORD_LIFETIME,
                        });
                        publish_ui(
                            ui.clone(),
                            BackendEvent::PasswordGenerated { password: display },
                        );
                    }
                    Err(error) => publish_runtime_operation_failure(
                        &runtime,
                        &mut unlocked,
                        vault_path,
                        ui.clone(),
                        password_generation_error_message(&error),
                    ),
                }
            }
            Ok(BackendCommand::CopyGeneratedPassword) => {
                if !unlocked {
                    continue;
                }
                let Some(generated) = active_generated_password
                    .as_ref()
                    .filter(|generated| Instant::now() < generated.expires_at)
                else {
                    active_generated_password = None;
                    publish_ui(ui.clone(), BackendEvent::GeneratedPasswordHidden);
                    publish_ui(
                        ui.clone(),
                        BackendEvent::UnlockedOperationFailed {
                            message: "生成结果已过期，请重新生成。".to_owned(),
                        },
                    );
                    continue;
                };
                match runtime.copy_generated_password(&generated.password) {
                    Ok(receipt) => publish_ui(
                        ui.clone(),
                        BackendEvent::Copied {
                            clear_after_seconds: receipt.clear_after().as_secs(),
                        },
                    ),
                    Err(_error) => {
                        active_generated_password = None;
                        publish_ui(ui.clone(), BackendEvent::GeneratedPasswordHidden);
                        publish_runtime_operation_failure(
                            &runtime,
                            &mut unlocked,
                            vault_path,
                            ui.clone(),
                            "复制失败；剪贴板不会保留本次内容。",
                        );
                    }
                }
            }
            Ok(BackendCommand::HideGeneratedPassword) => {
                if active_generated_password.take().is_some() {
                    publish_ui(ui.clone(), BackendEvent::GeneratedPasswordHidden);
                }
            }
            Ok(BackendCommand::Stop) | Err(RecvTimeoutError::Disconnected) => {
                let _report = runtime.lock(LockReason::ApplicationExit);
                return;
            }
            Err(RecvTimeoutError::Timeout) => {
                let security_report = runtime.poll_event_loop();
                if security_report.monitor_disconnected {
                    active_reveal = None;
                    active_quick_reveal = None;
                    active_history_reveal = None;
                    active_generated_password = None;
                    pending_recovery = None;
                    unlocked = false;
                    publish_ui(
                        ui.clone(),
                        BackendEvent::Fatal {
                            message: "Windows 安全事件监听已中断，保险库已强制锁定。".to_owned(),
                        },
                    );
                } else if security_report.applied_events != 0 && unlocked {
                    active_reveal = None;
                    active_quick_reveal = None;
                    active_history_reveal = None;
                    active_generated_password = None;
                    pending_recovery = None;
                    unlocked = false;
                    publish_ui(
                        ui.clone(),
                        BackendEvent::Locked {
                            vault_exists: vault_path.exists(),
                            message: "检测到锁屏、休眠或会话变化，保险库已自动锁定。".to_owned(),
                        },
                    );
                } else if active_reveal.is_some_and(|reveal| Instant::now() >= reveal.expires_at) {
                    hide_active_reveal(&mut runtime, &mut active_reveal, &ui);
                } else if active_quick_reveal
                    .is_some_and(|reveal| Instant::now() >= reveal.expires_at)
                {
                    hide_active_quick_reveal(&mut runtime, &mut active_quick_reveal, &quick_panel);
                } else if active_history_reveal.is_some_and(|deadline| Instant::now() >= deadline) {
                    active_history_reveal = None;
                    publish_ui(ui.clone(), BackendEvent::HistoryRevealHidden);
                } else if active_generated_password
                    .as_ref()
                    .is_some_and(|generated| Instant::now() >= generated.expires_at)
                {
                    active_generated_password = None;
                    publish_ui(ui.clone(), BackendEvent::GeneratedPasswordHidden);
                }
            }
        }
    }
}

struct RevealedEntry {
    active: ActiveReveal,
    password: String,
    credential_file_name: String,
}

fn reveal_standard_entry(
    runtime: &mut DesktopSecurityRuntime,
    entry_id: EntryId,
    source: AuthorizationSource,
) -> Result<RevealedEntry, ()> {
    let grant = runtime
        .issue_entry_lease(
            entry_id,
            AllowedActions::REVEAL.union(AllowedActions::COPY),
            source,
            REVEAL_LEASE_LIFETIME,
            LeaseUse::Reusable,
        )
        .map_err(|_error| ())?;
    finish_reveal(runtime, entry_id, grant.lease_id(), source)
}

fn reveal_secondary_entry(
    runtime: &mut DesktopSecurityRuntime,
    entry_id: EntryId,
    secondary_password: &SecretBytes,
    source: AuthorizationSource,
) -> Result<RevealedEntry, ()> {
    let grant = runtime
        .issue_secondary_authenticated_entry_lease(
            entry_id,
            secondary_password,
            AllowedActions::REVEAL.union(AllowedActions::COPY),
            source,
            REVEAL_LEASE_LIFETIME,
            LeaseUse::Reusable,
        )
        .map_err(|_error| ())?;
    finish_reveal(runtime, entry_id, grant.lease_id(), source)
}

fn finish_reveal(
    runtime: &mut DesktopSecurityRuntime,
    entry_id: EntryId,
    lease_id: LeaseId,
    source: AuthorizationSource,
) -> Result<RevealedEntry, ()> {
    let credential_file_name = runtime
        .authenticated_entry_summaries()
        .map_err(|_error| ())?
        .into_iter()
        .find(|entry| entry.entry_id() == entry_id)
        .and_then(|entry| entry.credential_file_name().map(str::to_owned))
        .unwrap_or_default();
    let secret =
        match runtime.open_entry_secret_with_lease(lease_id, entry_id, AuthorizationAction::Reveal)
        {
            Ok(secret) => secret,
            Err(_error) => {
                let _revoked = runtime.revoke_authorization_source(source);
                return Err(());
            }
        };
    let password = match String::from_utf8(secret.password().expose_secret().to_vec()) {
        Ok(password) => password,
        Err(_error) => {
            drop(secret);
            let _revoked = runtime.revoke_authorization_source(source);
            return Err(());
        }
    };
    drop(secret);
    Ok(RevealedEntry {
        active: ActiveReveal {
            entry_id,
            lease_id,
            expires_at: Instant::now() + REVEAL_LEASE_LIFETIME,
        },
        password,
        credential_file_name,
    })
}

fn hide_active_reveal(
    runtime: &mut DesktopSecurityRuntime,
    active_reveal: &mut Option<ActiveReveal>,
    ui: &slint::Weak<AppWindow>,
) {
    if active_reveal.take().is_some() {
        let _revoked = runtime.revoke_authorization_source(AuthorizationSource::MainWindow);
        publish_ui(ui.clone(), BackendEvent::RevealHidden);
    }
}

fn hide_active_quick_reveal(
    runtime: &mut DesktopSecurityRuntime,
    active_reveal: &mut Option<ActiveReveal>,
    panel: &slint::Weak<QuickPanel>,
) {
    if active_reveal.take().is_some() {
        let _revoked = runtime.revoke_authorization_source(AuthorizationSource::QuickPanel);
        publish_quick_panel(panel.clone(), QuickPanelEvent::RevealHidden);
    }
}

fn publish_runtime_operation_failure(
    runtime: &DesktopSecurityRuntime,
    unlocked: &mut bool,
    vault_path: &Path,
    ui: slint::Weak<AppWindow>,
    unlocked_message: &str,
) {
    if runtime.is_unlocked() {
        publish_ui(
            ui,
            BackendEvent::UnlockedOperationFailed {
                message: unlocked_message.to_owned(),
            },
        );
    } else {
        *unlocked = false;
        publish_ui(
            ui,
            BackendEvent::Locked {
                vault_exists: vault_path.exists(),
                message: "安全状态已经变化，保险库已锁定。".to_owned(),
            },
        );
    }
}

fn publish_quick_operation_failure(
    runtime: &DesktopSecurityRuntime,
    unlocked: &mut bool,
    vault_path: &Path,
    ui: &slint::Weak<AppWindow>,
    panel: &slint::Weak<QuickPanel>,
    message: &str,
) {
    publish_quick_panel(panel.clone(), QuickPanelEvent::Failed(message.to_owned()));
    if !runtime.is_unlocked() {
        *unlocked = false;
        publish_ui(
            ui.clone(),
            BackendEvent::Locked {
                vault_exists: vault_path.exists(),
                message: "安全状态已经变化，保险库已锁定。".to_owned(),
            },
        );
    }
}

fn unlock_and_collect(
    runtime: &mut DesktopSecurityRuntime,
    vault_path: &Path,
    password: &SecretBytes,
) -> Result<(u64, Vec<UiEntryData>, VaultSettingsV1), ()> {
    let report = runtime
        .unlock_from_path(vault_path, password)
        .map_err(|_error| ())?;
    collect_unlocked_state(runtime, report.summary().revision())
}

fn collect_unlocked_state(
    runtime: &mut DesktopSecurityRuntime,
    revision: u64,
) -> Result<(u64, Vec<UiEntryData>, VaultSettingsV1), ()> {
    let summaries = runtime
        .authenticated_entry_summaries()
        .map_err(|_error| ())?;
    let settings = runtime.authenticated_settings().map_err(|_error| ())?;
    Ok((revision, entry_summaries_to_ui(summaries), settings))
}

fn profile_data(profiles: &[LocalVaultProfile]) -> Vec<UiProfileData> {
    profiles
        .iter()
        .map(|profile| UiProfileData {
            id: profile.id().to_owned(),
            name: profile.display_name().to_owned(),
            picture_available: picture_unlock_image_for_vault(profile.vault_path()).is_some(),
        })
        .collect()
}

fn selected_profile_event(profile: &LocalVaultProfile) -> BackendEvent {
    let vault_path = profile.vault_path();
    BackendEvent::ProfileSelected {
        profile_id: profile.id().to_owned(),
        profile_name: profile.display_name().to_owned(),
        vault_exists: vault_path.is_file(),
        recovery_available: recovery_path_for_vault(vault_path)
            .map(|path| path.is_file())
            .unwrap_or(false),
        path_label: vault_path.display().to_string(),
        picture_image_path: prepare_picture_unlock_image_for_display(vault_path),
    }
}

fn entry_summaries_to_ui(summaries: Vec<AuthenticatedEntrySummary>) -> Vec<UiEntryData> {
    let now = system_unix_millis();
    summaries
        .into_iter()
        .map(|entry| {
            let (expiry_text, expired) = expiry_display(entry.expires_at_unix_millis(), now);
            UiEntryData {
                id: opaque_id_text(entry.entry_id().into_bytes()),
                initial: entry
                    .name()
                    .chars()
                    .next()
                    .map_or_else(|| "?".to_owned(), |value| value.to_uppercase().to_string()),
                name: entry.name().to_owned(),
                account: entry.username().to_owned(),
                protected_entry: entry.secondary_password_protected(),
                expiry_text,
                expired,
                credential_file: entry.credential_file_name().is_some(),
            }
        })
        .collect()
}

fn audit_summaries_to_ui(summaries: Vec<AuthenticatedAuditEventSummary>) -> Vec<UiAuditEventData> {
    summaries
        .into_iter()
        .map(|event| UiAuditEventData {
            sequence: event.sequence(),
            timestamp: format_unix_millis(event.timestamp_unix_millis()),
            event_type: audit_event_type_text(event.event_type()).to_owned(),
            subject: event.entry_name_snapshot().unwrap_or("保险库").to_owned(),
            details: audit_event_details(event.event_type(), event.changed_fields()),
            warning: matches!(
                event.event_type(),
                AuditEventTypeV1::EntryDeleted | AuditEventTypeV1::RecoveryRestored
            ),
        })
        .collect()
}

fn history_summaries_to_ui(summaries: Vec<AuthenticatedHistorySummary>) -> Vec<UiHistoryData> {
    summaries
        .into_iter()
        .map(|history| UiHistoryData {
            id: opaque_id_text(history.history_id().into_bytes()),
            timestamp: format_unix_millis(history.created_at_unix_millis()),
            reason: history_reason_text(history.reason()).to_owned(),
        })
        .collect()
}

const fn history_reason_text(reason: HistoryReasonV1) -> &'static str {
    match reason {
        HistoryReasonV1::ManualChange => "手动修改",
        HistoryReasonV1::GeneratedReplacement => "生成器替换",
        HistoryReasonV1::ImportReplacement => "导入替换",
        HistoryReasonV1::HistoryRestore => "历史恢复",
    }
}

fn load_history_view(
    runtime: &mut DesktopSecurityRuntime,
    entry_id: EntryId,
) -> Result<(EntryActionPrompt, Vec<UiHistoryData>), ()> {
    let prompt = entry_action_prompt(runtime, entry_id)?;
    let histories = runtime
        .authenticated_history_summaries(entry_id)
        .map_err(|_error| ())?;
    Ok((prompt, history_summaries_to_ui(histories)))
}

const fn audit_event_type_text(event_type: AuditEventTypeV1) -> &'static str {
    match event_type {
        AuditEventTypeV1::EntryCreated => "新建档案",
        AuditEventTypeV1::EntryModified => "修改档案",
        AuditEventTypeV1::EntryDeleted => "删除档案",
        AuditEventTypeV1::HistoryPruned => "清理密码历史",
        AuditEventTypeV1::MasterPasswordChanged => "修改主密码",
        AuditEventTypeV1::SettingsChanged => "修改设置",
        AuditEventTypeV1::RecoveryRestored => "恢复保险库",
    }
}

fn audit_event_details(event_type: AuditEventTypeV1, fields: AuditChangedFieldsV1) -> String {
    if matches!(event_type, AuditEventTypeV1::EntryDeleted) {
        return "密码学删除：当前版本不再保留该项目密文、包装密钥或历史。".to_owned();
    }
    let names = [
        (AuditChangedFieldsV1::NAME, "名称"),
        (AuditChangedFieldsV1::USERNAME, "账号"),
        (AuditChangedFieldsV1::URL_TEXT, "网址"),
        (AuditChangedFieldsV1::NOTES, "备注"),
        (AuditChangedFieldsV1::TAGS, "标签/有效期"),
        (AuditChangedFieldsV1::PROTECTION, "二级保护"),
        (AuditChangedFieldsV1::SECONDARY_HINT, "二级密码提示"),
        (AuditChangedFieldsV1::PASSWORD, "密码"),
        (AuditChangedFieldsV1::HISTORY, "密码历史"),
        (AuditChangedFieldsV1::HISTORY_POLICY, "历史保留策略"),
        (AuditChangedFieldsV1::THEME, "外观"),
        (AuditChangedFieldsV1::MASTER_PASSWORD, "主密码"),
        (AuditChangedFieldsV1::AUTO_LOCK, "自动锁定"),
        (AuditChangedFieldsV1::CLIPBOARD_TIMEOUT, "剪贴板清理"),
        (AuditChangedFieldsV1::FLOATING_BALL, "悬浮球"),
        (AuditChangedFieldsV1::VAULT_CONTENTS, "保险库内容"),
    ]
    .into_iter()
    .filter_map(|(field, name)| fields.contains(field).then_some(name))
    .collect::<Vec<_>>();
    if names.is_empty() {
        "未记录任何字段值。".to_owned()
    } else {
        format!("变更字段：{}（仅记录字段名称）", names.join("、"))
    }
}

fn format_unix_millis(value: u64) -> String {
    UNIX_EPOCH
        .checked_add(Duration::from_millis(value))
        .map_or_else(
            || "时间不可用".to_owned(),
            |value| format_system_time(Some(value)),
        )
}

const MILLIS_PER_DAY: u64 = 24 * 60 * 60 * 1_000;

fn system_unix_millis() -> Option<u64> {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()?
            .as_millis(),
    )
    .ok()
}

fn parse_validity_days(value: &str) -> Result<Option<u32>, &'static str> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    let days = value
        .parse::<u32>()
        .map_err(|_| "有效天数必须是整数；留空表示永久有效。")?;
    if !(MIN_ENTRY_VALIDITY_DAYS..=MAX_ENTRY_VALIDITY_DAYS).contains(&days) {
        return Err("有效天数须在 1 至 3650 之间；留空表示永久有效。");
    }
    Ok(Some(days))
}

fn expiry_display(expires_at: Option<u64>, now: Option<u64>) -> (String, bool) {
    match expires_at {
        None => ("永久有效".to_owned(), false),
        Some(expires_at) if now.is_some_and(|now| now >= expires_at) => (
            format!(
                "以用户设置日期为参考，该密码已过期（{}）",
                format_expiry_date(expires_at)
            ),
            true,
        ),
        Some(expires_at) => (format!("有效至 {}", format_expiry_date(expires_at)), false),
    }
}

fn editable_expiry(expires_at: Option<u64>) -> (String, String) {
    let Some(expires_at) = expires_at else {
        return (String::new(), "未设置有效日期，默认永久有效。".to_owned());
    };
    let Some(now) = system_unix_millis() else {
        return (
            String::new(),
            format!(
                "系统时间不可用；原有效日期为 {}。",
                format_expiry_date(expires_at)
            ),
        );
    };
    if now >= expires_at {
        return (
            String::new(),
            format!(
                "以用户设置日期为参考，该密码已过期（{}）；填写新天数或留空改为永久。",
                format_expiry_date(expires_at)
            ),
        );
    }
    let remaining_days = (expires_at - now - 1) / MILLIS_PER_DAY + 1;
    (
        remaining_days.to_string(),
        format!(
            "当前有效至 {}；保存时按剩余天数重新计算。",
            format_expiry_date(expires_at)
        ),
    )
}

fn format_expiry_date(value: u64) -> String {
    UNIX_EPOCH
        .checked_add(Duration::from_millis(value))
        .map_or_else(
            || "日期不可用".to_owned(),
            |value| {
                DateTime::<Local>::from(value)
                    .format("%Y-%m-%d")
                    .to_string()
            },
        )
}

fn entry_action_prompt(
    runtime: &mut DesktopSecurityRuntime,
    entry_id: EntryId,
) -> Result<EntryActionPrompt, ()> {
    let summary = runtime
        .authenticated_entry_summaries()
        .map_err(|_error| ())?
        .into_iter()
        .find(|entry| entry.entry_id() == entry_id)
        .ok_or(())?;
    let (protected_entry, secondary_hint) = match runtime.secondary_password_challenge(entry_id) {
        Ok(challenge) => (true, challenge.hint().to_owned()),
        Err(DesktopSecondaryChallengeError::Application(
            SecondaryPasswordChallengeError::SecondaryPasswordNotRequired,
        )) => (false, String::new()),
        Err(_error) => return Err(()),
    };
    Ok(EntryActionPrompt {
        entry_id,
        name: summary.name().to_owned(),
        username: summary.username().to_owned(),
        protected_entry,
        secondary_hint,
        expires_at_unix_millis: summary.expires_at_unix_millis(),
        credential_file_name: summary.credential_file_name().map(str::to_owned),
    })
}

fn opaque_id_text(bytes: [u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(32);
    for byte in bytes {
        text.push(char::from(HEX[usize::from(byte >> 4)]));
        text.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    text
}

fn parse_entry_id(text: &str) -> Option<EntryId> {
    if text.len() != 32 || !text.is_ascii() {
        return None;
    }
    let mut bytes = [0_u8; 16];
    for (index, pair) in text.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let pair = core::str::from_utf8(pair).ok()?;
        bytes[index] = u8::from_str_radix(pair, 16).ok()?;
    }
    let entry_id = EntryId::from_bytes(bytes);
    (!entry_id.is_zero()).then_some(entry_id)
}

fn parse_history_id(text: &str) -> Option<HistoryId> {
    if text.len() != 32 || !text.is_ascii() {
        return None;
    }
    let mut bytes = [0_u8; 16];
    for (index, pair) in text.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let pair = core::str::from_utf8(pair).ok()?;
        bytes[index] = u8::from_str_radix(pair, 16).ok()?;
    }
    let history_id = HistoryId::from_bytes(bytes);
    (!history_id.is_zero()).then_some(history_id)
}

fn format_system_time(value: Option<SystemTime>) -> String {
    value.map_or_else(
        || "不可用".to_owned(),
        |value| {
            DateTime::<Local>::from(value)
                .format("%Y-%m-%d %H:%M:%S")
                .to_string()
        },
    )
}

const fn recovery_relation_text(relation: RecoveryRevisionRelation) -> &'static str {
    match relation {
        RecoveryRevisionRelation::Older => "recovery 比当前版本旧（常见状态）",
        RecoveryRevisionRelation::Same => "recovery 与当前 revision 相同",
        RecoveryRevisionRelation::Newer => "recovery 比当前版本新（请谨慎核对）",
    }
}

const fn creation_error_message(error: &DesktopVaultCreationError) -> &'static str {
    match error {
        DesktopVaultCreationError::MasterPasswordTooShort => "主密码至少需要 12 个字符。",
        DesktopVaultCreationError::MasterPasswordTooLong => "主密码过长，请控制在 1024 字节以内。",
        DesktopVaultCreationError::MasterPasswordIsNotUtf8 => "主密码不是有效文本。",
        DesktopVaultCreationError::Platform(_) => {
            "无法创建保险库：目标可能已存在，或本地目录当前不可写。"
        }
        DesktopVaultCreationError::Payload(_) | DesktopVaultCreationError::Structured(_) => {
            "加密保险库创建失败；没有保存未认证的数据。"
        }
    }
}

const fn entry_creation_error_forces_lock(error: &DesktopEntryCreationError) -> bool {
    matches!(
        error,
        DesktopEntryCreationError::InterruptedBeforeCommit(_)
            | DesktopEntryCreationError::CommittedThenInterrupted(_)
            | DesktopEntryCreationError::VaultLocked
            | DesktopEntryCreationError::Commit(_)
    )
}

const fn entry_creation_error_message(error: &DesktopEntryCreationError) -> &'static str {
    match error {
        DesktopEntryCreationError::InterruptedBeforeCommit(_) => {
            "检测到系统安全状态变化，本次保存已取消并锁定保险库。"
        }
        DesktopEntryCreationError::CommittedThenInterrupted(_) => {
            "档案已保存，但系统安全状态随后变化；保险库已锁定。"
        }
        DesktopEntryCreationError::VaultLocked | DesktopEntryCreationError::Commit(_) => {
            "安全上下文已失效，保险库已锁定；请重新解锁确认保存结果。"
        }
        DesktopEntryCreationError::VaultPathMismatch => {
            "保存位置与当前解锁的保险库不一致，已拒绝写入。"
        }
        DesktopEntryCreationError::InvalidSystemTime => "系统时间不可用，未保存密码档。",
        DesktopEntryCreationError::InvalidValidityDays => {
            "有效天数须在 1 至 3650 之间，未保存密码档。"
        }
        DesktopEntryCreationError::IdentifierGenerationFailed => {
            "Windows 安全随机源未能生成档案标识，未保存密码档。"
        }
        DesktopEntryCreationError::Metadata(_) => "名称或账号为空、过长或格式无效。",
        DesktopEntryCreationError::Secret(_) => "项目密码为空、过长或格式无效。",
        DesktopEntryCreationError::Preparation(_) => "无法生成加密档案；请检查二级密码和提示长度。",
        DesktopEntryCreationError::Persistence(_) => {
            "磁盘保存失败或保险库已被其他进程修改，原档案保持有效。"
        }
    }
}

const fn entry_modification_error_forces_lock(error: &DesktopEntryModificationError) -> bool {
    matches!(
        error,
        DesktopEntryModificationError::InterruptedBeforeCommit(_)
            | DesktopEntryModificationError::CommittedThenInterrupted(_)
            | DesktopEntryModificationError::VaultLocked
            | DesktopEntryModificationError::Commit(_)
    )
}

const fn entry_modification_error_message(error: &DesktopEntryModificationError) -> &'static str {
    match error {
        DesktopEntryModificationError::InterruptedBeforeCommit(_) => {
            "检测到系统安全状态变化，本次修改已取消并锁定保险库。"
        }
        DesktopEntryModificationError::CommittedThenInterrupted(_) => {
            "档案已修改，但系统安全状态随后变化；保险库已锁定。"
        }
        DesktopEntryModificationError::VaultLocked | DesktopEntryModificationError::Commit(_) => {
            "安全上下文已失效，保险库已锁定；请重新解锁确认修改结果。"
        }
        DesktopEntryModificationError::VaultPathMismatch => {
            "保存位置与当前解锁的保险库不一致，已拒绝修改。"
        }
        DesktopEntryModificationError::InvalidSystemTime => "系统时间不可用，未修改密码档。",
        DesktopEntryModificationError::InvalidValidityDays => {
            "有效天数须在 1 至 3650 之间，未修改密码档。"
        }
        DesktopEntryModificationError::IdentifierGenerationFailed => {
            "Windows 安全随机源未能生成事务标识，未修改密码档。"
        }
        DesktopEntryModificationError::Secret(_) => "新密码为空、过长或格式无效。",
        DesktopEntryModificationError::Preparation(_) => {
            "修改被拒绝：内容可能未变化，或二级密码不正确。"
        }
        DesktopEntryModificationError::Persistence(_) => {
            "磁盘保存失败或保险库已被其他进程修改，原档案保持有效。"
        }
    }
}

const fn entry_deletion_error_forces_lock(error: &DesktopEntryDeletionError) -> bool {
    matches!(
        error,
        DesktopEntryDeletionError::InterruptedBeforeCommit(_)
            | DesktopEntryDeletionError::CommittedThenInterrupted(_)
            | DesktopEntryDeletionError::VaultLocked
            | DesktopEntryDeletionError::Commit(_)
    )
}

const fn entry_deletion_error_message(error: &DesktopEntryDeletionError) -> &'static str {
    match error {
        DesktopEntryDeletionError::InterruptedBeforeCommit(_) => {
            "检测到系统安全状态变化，本次删除已取消并锁定保险库。"
        }
        DesktopEntryDeletionError::CommittedThenInterrupted(_) => {
            "档案已删除，但系统安全状态随后变化；保险库已锁定。"
        }
        DesktopEntryDeletionError::VaultLocked | DesktopEntryDeletionError::Commit(_) => {
            "安全上下文已失效，保险库已锁定；请重新解锁确认删除结果。"
        }
        DesktopEntryDeletionError::VaultPathMismatch => {
            "保存位置与当前解锁的保险库不一致，已拒绝删除。"
        }
        DesktopEntryDeletionError::InvalidSystemTime => "系统时间不可用，未删除密码档。",
        DesktopEntryDeletionError::IdentifierGenerationFailed => {
            "Windows 安全随机源未能生成事务标识，未删除密码档。"
        }
        DesktopEntryDeletionError::Preparation(_) => {
            "删除被拒绝：名称确认不匹配，或二级密码不正确。"
        }
        DesktopEntryDeletionError::Persistence(_) => {
            "磁盘保存失败或保险库已被其他进程修改，原档案保持有效。"
        }
    }
}

const fn settings_change_error_message(error: &DesktopSettingsChangeError) -> &'static str {
    match error {
        DesktopSettingsChangeError::InterruptedBeforeCommit(_) => {
            "检测到系统安全状态变化，本次设置保存已取消并锁定保险库。"
        }
        DesktopSettingsChangeError::CommittedThenInterrupted(_) => {
            "设置已保存，但系统安全状态随后变化；保险库已锁定。"
        }
        DesktopSettingsChangeError::VaultLocked | DesktopSettingsChangeError::Commit(_) => {
            "安全上下文已失效，保险库已锁定；请重新解锁确认设置。"
        }
        DesktopSettingsChangeError::VaultPathMismatch => {
            "保存位置与当前解锁的保险库不一致，已拒绝保存设置。"
        }
        DesktopSettingsChangeError::InvalidSystemTime => "系统时间不可用，设置未保存。",
        DesktopSettingsChangeError::InactivityDeadlineUnavailable => {
            "无法建立自动锁定计时，设置未保存。"
        }
        DesktopSettingsChangeError::IdentifierGenerationFailed => {
            "Windows 安全随机源未能生成审计标识，设置未保存。"
        }
        DesktopSettingsChangeError::Settings(_) => "设置值无效，未写入保险库。",
        DesktopSettingsChangeError::Preparation(_) => "设置没有变化，或加密候选被安全校验拒绝。",
        DesktopSettingsChangeError::Persistence(_) => {
            "磁盘保存失败或保险库已被其他进程修改，原设置保持有效。"
        }
    }
}

const fn password_generation_error_message(error: &DesktopPasswordGenerationError) -> &'static str {
    match error {
        DesktopPasswordGenerationError::InvalidLength => "密码长度必须在 8 至 128 位之间。",
        DesktopPasswordGenerationError::RandomSourceUnavailable => {
            "Windows 加密随机源不可用，已拒绝生成密码。"
        }
        DesktopPasswordGenerationError::VaultLocked
        | DesktopPasswordGenerationError::InterruptedBySecurityEvent(_) => {
            "安全状态已经变化，密码未生成；保险库已锁定。"
        }
    }
}

const fn master_password_change_error_message(
    error: &DesktopMasterPasswordChangeError,
) -> &'static str {
    match error {
        DesktopMasterPasswordChangeError::InterruptedBeforeCommit(_)
        | DesktopMasterPasswordChangeError::VaultLocked => {
            "检测到系统安全状态变化，主密码未修改；保险库已锁定。"
        }
        DesktopMasterPasswordChangeError::VaultPathMismatch => {
            "保存位置与当前解锁的保险库不一致，已拒绝修改主密码。"
        }
        DesktopMasterPasswordChangeError::NewPasswordTooShort => "新主密码至少需要 12 个字符。",
        DesktopMasterPasswordChangeError::NewPasswordTooLong => {
            "新主密码过长，UTF-8 编码不能超过 1024 字节。"
        }
        DesktopMasterPasswordChangeError::NewPasswordIsNotUtf8 => "新主密码不是有效文本。",
        DesktopMasterPasswordChangeError::PasswordUnchanged => "新主密码不能与当前主密码相同。",
        DesktopMasterPasswordChangeError::InvalidSystemTime => "系统时间不可用，主密码未修改。",
        DesktopMasterPasswordChangeError::IdentifierGenerationFailed => {
            "Windows 安全随机源未能生成审计标识，主密码未修改。"
        }
        DesktopMasterPasswordChangeError::Candidate(_) => {
            "当前主密码错误，或保险库未能通过完整认证；主密码未修改。"
        }
        DesktopMasterPasswordChangeError::CandidateInvariantFailed => {
            "新保险库 revision 校验失败，主密码未修改。"
        }
        DesktopMasterPasswordChangeError::Persistence(_) => {
            "磁盘保存失败或保险库已被其他进程修改，主密码未修改。"
        }
    }
}

const fn picture_unlock_error_message(_error: &DesktopPictureUnlockError) -> &'static str {
    "无法解锁：图片、点击顺序或包装文件不匹配，亦可能是保险库已变化。"
}

const fn picture_configuration_error_message(
    error: &DesktopPictureUnlockConfigurationError,
) -> &'static str {
    match error {
        DesktopPictureUnlockConfigurationError::InterruptedBeforeCommit(_)
        | DesktopPictureUnlockConfigurationError::VaultLocked
        | DesktopPictureUnlockConfigurationError::VaultPathMismatch
        | DesktopPictureUnlockConfigurationError::CurrentRevisionChanged => {
            "安全状态或保险库版本已变化；图片解锁未保存。"
        }
        DesktopPictureUnlockConfigurationError::CurrentPasswordAuthentication(_) => {
            "当前文本恢复密码错误；图片解锁未保存。"
        }
        DesktopPictureUnlockConfigurationError::ImageRead(_)
        | DesktopPictureUnlockConfigurationError::UnsafeImageFile
        | DesktopPictureUnlockConfigurationError::UnsupportedImageFormat => {
            "无法安全读取图片；仅支持小于 32 MiB 的本地 PNG 或 JPEG。"
        }
        DesktopPictureUnlockConfigurationError::InvalidGesture(_) => {
            "图片点击顺序必须包含 6 至 16 个有效位置。"
        }
        DesktopPictureUnlockConfigurationError::VaultRead(_)
        | DesktopPictureUnlockConfigurationError::Wrapper(_)
        | DesktopPictureUnlockConfigurationError::InvalidSidecarPath
        | DesktopPictureUnlockConfigurationError::ImageWrite(_)
        | DesktopPictureUnlockConfigurationError::SidecarWrite(_) => {
            "图片解锁加密或原子保存失败；文本恢复密码和保险库没有改变。"
        }
        DesktopPictureUnlockConfigurationError::CommittedThenInterrupted(_) => {
            "图片解锁已保存，但系统安全状态发生变化；保险库已锁定。"
        }
    }
}

const fn recovery_inspection_error_message(error: &DesktopRecoveryInspectionError) -> &'static str {
    match error {
        DesktopRecoveryInspectionError::InterruptedBySecurityEvent(_)
        | DesktopRecoveryInspectionError::VaultLocked
        | DesktopRecoveryInspectionError::CurrentRevisionChanged => {
            "安全状态或当前 revision 已变化，保险库已锁定；请重新解锁后检查。"
        }
        DesktopRecoveryInspectionError::VaultPathMismatch => {
            "恢复目标与当前解锁的保险库不一致，已拒绝检查。"
        }
        DesktopRecoveryInspectionError::Inspection(_) => {
            "无法认证 recovery：文件可能不存在、密码错误、文件损坏或不属于当前保险库。"
        }
    }
}

const fn recovery_restore_error_message(error: &DesktopRecoveryRestoreError) -> &'static str {
    match error {
        DesktopRecoveryRestoreError::InterruptedBeforeCommit(_)
        | DesktopRecoveryRestoreError::VaultLocked => "安全状态已变化，恢复未提交；保险库已锁定。",
        DesktopRecoveryRestoreError::VaultPathMismatch => {
            "恢复检查已失效或目标不一致，请重新检查 recovery。"
        }
        DesktopRecoveryRestoreError::InvalidSystemTime => "系统时间不可用，恢复未提交。",
        DesktopRecoveryRestoreError::IdentifierGenerationFailed => {
            "Windows 安全随机源未能生成恢复审计标识，恢复未提交。"
        }
        DesktopRecoveryRestoreError::Candidate(_) => {
            "无法生成恢复版本：两份主密码可能错误，或检查结果已经失效。"
        }
        DesktopRecoveryRestoreError::Persistence(_) => {
            "恢复保存失败或当前文件已变化；保险库已锁定，请重新解锁确认磁盘状态。"
        }
    }
}

fn publish_ui(ui: slint::Weak<AppWindow>, event: BackendEvent) {
    let _invoke_result = slint::invoke_from_event_loop(move || {
        let Some(ui) = ui.upgrade() else {
            return;
        };
        match event {
            BackendEvent::Ready { profiles } => {
                ui.set_backend_ready(true);
                set_profile_model(&ui, profiles);
                ui.set_profile_selector_open(true);
                ui.set_selected_profile_id("".into());
                ui.set_selected_profile_name("".into());
                ui.set_vault_exists(false);
                ui.set_recovery_available(false);
                ui.set_vault_unlocked(false);
                ui.set_operation_busy(false);
                ui.set_vault_path_label("".into());
                ui.set_status_message("请选择一个本地账户；账户名称在锁定前可见。".into());
                clear_authenticated_view(&ui);
            }
            BackendEvent::ProfilesChanged { profiles } => {
                set_profile_model(&ui, profiles);
            }
            BackendEvent::ProfileSelected {
                profile_id,
                profile_name,
                vault_exists,
                recovery_available,
                path_label,
                picture_image_path,
            } => {
                ui.set_selected_profile_id(profile_id.into());
                ui.set_selected_profile_name(profile_name.into());
                ui.set_profile_selector_open(false);
                ui.set_new_profile_open(false);
                ui.set_vault_exists(vault_exists);
                ui.set_recovery_available(recovery_available);
                ui.set_vault_unlocked(false);
                ui.set_operation_busy(false);
                ui.set_vault_path_label(path_label.into());
                let picture = picture_image_path.and_then(|path| Image::load_from_path(&path).ok());
                let picture_available = picture.is_some();
                ui.set_picture_unlock_available(picture_available);
                ui.set_picture_unlock_mode(picture_available);
                ui.set_picture_unlock_click_count(0);
                ui.set_picture_unlock_image(picture.unwrap_or_default());
                ui.set_status_message(if vault_exists && recovery_available {
                    "已找到保险库及上一有效 revision；解锁后可在设置中检查 recovery。".into()
                } else if vault_exists {
                    if picture_available {
                        "可点击图片完成便捷解锁，也可切换到文本恢复密码。".into()
                    } else {
                        "本地保险库已找到，请输入文本恢复密码。".into()
                    }
                } else if recovery_available {
                    "当前保险库缺失，但检测到 recovery；已阻止新建，请先人工恢复文件。".into()
                } else {
                    "尚未发现保险库；创建操作不会覆盖已有文件。".into()
                });
                clear_authenticated_view(&ui);
            }
            BackendEvent::Unlocked {
                revision,
                entries,
                message,
            } => {
                let protected_count = entries.iter().filter(|entry| entry.protected_entry).count();
                let expired_count = entries.iter().filter(|entry| entry.expired).count();
                let entry_count = entries.len();
                let model = entries.into_iter().map(|entry| UiEntrySummary {
                    id: entry.id.into(),
                    initial: entry.initial.into(),
                    name: entry.name.into(),
                    account: entry.account.into(),
                    protected_entry: entry.protected_entry,
                    expiry_text: entry.expiry_text.into(),
                    expired: entry.expired,
                    credential_file: entry.credential_file,
                });
                ui.set_entry_summaries(ModelRc::new(VecModel::from_iter(model)));
                ui.set_entry_count(saturating_slint_int(entry_count));
                ui.set_visible_entry_count(saturating_slint_int(entry_count));
                ui.set_protected_entry_count(saturating_slint_int(protected_count));
                ui.set_expired_entry_count(saturating_slint_int(expired_count));
                ui.set_vault_revision(saturating_slint_revision(revision));
                ui.set_status_message(if expired_count == 0 {
                    message.into()
                } else {
                    format!(
                        "{message} 提醒：以用户设置日期为参考，已有 {expired_count} 个密码过期。"
                    )
                    .into()
                });
                ui.set_vault_exists(true);
                ui.set_backend_ready(true);
                ui.set_operation_busy(false);
                ui.set_current_page(0);
                ui.set_search_query("".into());
                ui.set_new_entry_open(false);
                clear_reveal_view(&ui);
                clear_audit_view(&ui);
                clear_edit_view(&ui);
                clear_history_view(&ui);
                clear_delete_view(&ui);
                clear_recovery_view(&ui);
                ui.set_vault_unlocked(true);
            }
            BackendEvent::Locked {
                vault_exists,
                message,
            }
            | BackendEvent::OperationFailed {
                vault_exists,
                message,
            } => {
                clear_authenticated_view(&ui);
                ui.set_vault_unlocked(false);
                ui.set_vault_exists(vault_exists);
                ui.set_backend_ready(true);
                ui.set_operation_busy(false);
                ui.set_status_message(message.into());
            }
            BackendEvent::UnlockedOperationFailed { message } => {
                ui.set_operation_busy(false);
                ui.set_status_message(message.into());
            }
            BackendEvent::SearchResults { entries } => {
                let visible_count = entries.len();
                let model = entries.into_iter().map(|entry| UiEntrySummary {
                    id: entry.id.into(),
                    initial: entry.initial.into(),
                    name: entry.name.into(),
                    account: entry.account.into(),
                    protected_entry: entry.protected_entry,
                    expiry_text: entry.expiry_text.into(),
                    expired: entry.expired,
                    credential_file: entry.credential_file,
                });
                ui.set_entry_summaries(ModelRc::new(VecModel::from_iter(model)));
                ui.set_visible_entry_count(saturating_slint_int(visible_count));
            }
            BackendEvent::AuditResults { events } => {
                let visible_count = events.len();
                let model = events.into_iter().map(|event| UiAuditEvent {
                    sequence: saturating_slint_revision(event.sequence),
                    timestamp: event.timestamp.into(),
                    event_type: event.event_type.into(),
                    subject: event.subject.into(),
                    details: event.details.into(),
                    warning: event.warning,
                });
                ui.set_audit_events(ModelRc::new(VecModel::from_iter(model)));
                ui.set_visible_audit_event_count(saturating_slint_int(visible_count));
                ui.set_operation_busy(false);
                ui.set_status_message(
                    format!("已从认证审计链读取 {visible_count} 条记录。没有读取密码内容。").into(),
                );
            }
            BackendEvent::HistoryReady {
                entry_id,
                name,
                protected_entry,
                secondary_hint,
                histories,
                revision,
                message,
            } => {
                let count = histories.len();
                let model = histories.into_iter().map(|history| UiHistorySummary {
                    id: history.id.into(),
                    timestamp: history.timestamp.into(),
                    reason: history.reason.into(),
                });
                ui.set_history_summaries(ModelRc::new(VecModel::from_iter(model)));
                ui.set_history_entry_id(entry_id.into());
                ui.set_history_entry_name(name.into());
                ui.set_history_entry_protected(protected_entry);
                ui.set_history_secondary_hint(secondary_hint.into());
                ui.set_history_count(saturating_slint_int(count));
                ui.set_history_open(true);
                ui.set_history_credentials_open(false);
                ui.set_operation_busy(false);
                ui.set_status_message(message.into());
                if let Some(revision) = revision {
                    ui.set_vault_revision(saturating_slint_revision(revision));
                }
            }
            BackendEvent::HistoryRevealed {
                history_id,
                password,
            } => {
                ui.set_revealed_history_id(history_id.into());
                ui.set_revealed_history_password(password.into());
                ui.set_operation_busy(false);
                ui.set_status_message("历史密码已临时显示，10 秒后自动隐藏。".into());
            }
            BackendEvent::HistoryRevealHidden => {
                clear_history_reveal_view(&ui);
            }
            BackendEvent::EditReady {
                entry_id,
                name,
                username,
                protected_entry,
                secondary_hint,
                validity_days,
                expiry_status,
                credential_file_name,
            } => {
                clear_reveal_view(&ui);
                ui.set_edit_entry_id(entry_id.into());
                ui.set_edit_entry_name(name.into());
                ui.set_edit_entry_username(username.into());
                ui.set_edit_entry_protected(protected_entry);
                ui.set_edit_secondary_hint(secondary_hint.into());
                ui.set_edit_entry_validity_days(validity_days.into());
                ui.set_edit_entry_expiry_status(expiry_status.into());
                ui.set_edit_current_file_name(credential_file_name.into());
                ui.set_edit_entry_file_name("".into());
                ui.set_edit_open(true);
                ui.set_operation_busy(false);
                ui.set_status_message("可以修改名称、账号或设置新密码。".into());
            }
            BackendEvent::DeleteReady {
                entry_id,
                name,
                protected_entry,
                secondary_hint,
            } => {
                clear_reveal_view(&ui);
                ui.set_delete_entry_id(entry_id.into());
                ui.set_delete_entry_name(name.into());
                ui.set_delete_entry_protected(protected_entry);
                ui.set_delete_secondary_hint(secondary_hint.into());
                ui.set_delete_open(true);
                ui.set_operation_busy(false);
                ui.set_status_message("请阅读删除影响并输入完整名称确认。".into());
            }
            BackendEvent::RecoveryReady {
                current_revision,
                recovery_revision,
                current_entry_count,
                recovery_entry_count,
                current_modified,
                recovery_modified,
                relation,
            } => {
                ui.set_recovery_current_revision(saturating_slint_revision(current_revision));
                ui.set_recovery_selected_revision(saturating_slint_revision(recovery_revision));
                ui.set_recovery_current_entry_count(saturating_slint_int(current_entry_count));
                ui.set_recovery_selected_entry_count(saturating_slint_int(recovery_entry_count));
                ui.set_recovery_current_modified(current_modified.into());
                ui.set_recovery_selected_modified(recovery_modified.into());
                ui.set_recovery_relation(relation.into());
                ui.set_recovery_credentials_open(false);
                ui.set_recovery_review_open(true);
                ui.set_operation_busy(false);
                ui.set_status_message("两份文件已完整认证；请核对版本后再确认恢复。".into());
            }
            BackendEvent::SettingsApplied {
                settings,
                revision,
                message,
            } => {
                let [red, green, blue] = settings.accent_rgb();
                ui.set_dark_mode(matches!(
                    settings.theme(),
                    ThemeModeV1::System | ThemeModeV1::Dark
                ));
                ui.set_accent(slint::Color::from_rgb_u8(red, green, blue));
                ui.set_accent_red(i32::from(red));
                ui.set_accent_green(i32::from(green));
                ui.set_accent_blue(i32::from(blue));
                ui.set_auto_lock_seconds(
                    i32::try_from(settings.auto_lock_seconds()).unwrap_or(i32::MAX),
                );
                ui.set_floating_ball_enabled(settings.floating_ball_enabled());
                ui.set_effects_enabled(settings.motion_effects_enabled());
                ui.set_history_enabled(matches!(
                    settings.history_policy(),
                    PasswordHistoryPolicyV1::Enabled { .. }
                ));
                if let Some(revision) = revision {
                    ui.set_vault_revision(saturating_slint_revision(revision));
                }
                if let Some(message) = message {
                    ui.set_status_message(message.into());
                }
                ui.set_operation_busy(false);
            }
            BackendEvent::SecondaryChallenge {
                entry_id,
                name,
                hint,
            } => {
                clear_reveal_view(&ui);
                ui.set_secondary_entry_id(entry_id.into());
                ui.set_secondary_entry_name(name.into());
                ui.set_secondary_hint(hint.into());
                ui.set_secondary_open(true);
                ui.set_operation_busy(false);
                ui.set_status_message("该密码档需要二级密码验证。".into());
            }
            BackendEvent::Revealed {
                entry_id,
                password,
                credential_file_name,
            } => {
                clear_reveal_view(&ui);
                ui.set_revealed_entry_id(entry_id.into());
                ui.set_revealed_password(password.into());
                ui.set_revealed_credential_file_name(credential_file_name.into());
                ui.set_operation_busy(false);
                ui.set_status_message(if ui.get_revealed_credential_file_name().is_empty() {
                    "密码已临时显示，10 秒后自动隐藏。".into()
                } else {
                    "密码文件已临时解密，10 秒后自动隐藏。".into()
                });
            }
            BackendEvent::RevealHidden => {
                clear_reveal_view(&ui);
            }
            BackendEvent::Copied {
                clear_after_seconds,
            } => {
                ui.set_operation_busy(false);
                ui.set_status_message(
                    format!(
                        "内容已复制；若剪贴板内容未被替换，将在 {clear_after_seconds} 秒后清除。"
                    )
                    .into(),
                );
            }
            BackendEvent::PasswordGenerated { password } => {
                ui.set_generated_password(password.into());
                ui.set_generated_password_visible(true);
                ui.set_operation_busy(false);
                ui.set_status_message("密码已在本机生成，30 秒后自动隐藏。".into());
            }
            BackendEvent::GeneratedPasswordHidden => {
                clear_generated_password_view(&ui);
            }
            BackendEvent::PictureUnlockConfigured { image_path } => {
                match Image::load_from_path(&image_path) {
                    Ok(image) => {
                        ui.set_picture_unlock_image(image);
                        ui.set_picture_unlock_available(true);
                        ui.set_picture_unlock_mode(true);
                        ui.set_picture_settings_open(false);
                        ui.set_picture_setup_image_path("".into());
                        ui.set_picture_setup_image(Image::default());
                        ui.set_operation_busy(false);
                        ui.set_status_message(
                            "图片便捷解锁已原子保存；文本恢复密码仍然有效。".into(),
                        );
                    }
                    Err(_error) => {
                        ui.set_operation_busy(false);
                        ui.set_status_message(
                            "图片解锁已保存，但界面无法重新载入本地图片。".into(),
                        );
                    }
                }
            }
            BackendEvent::PictureUnlockUnavailable => {
                ui.set_picture_unlock_available(false);
                ui.set_picture_unlock_mode(false);
                ui.set_picture_unlock_click_count(0);
                ui.set_picture_unlock_image(Image::default());
            }
            BackendEvent::Fatal { message } => {
                clear_authenticated_view(&ui);
                ui.set_vault_unlocked(false);
                ui.set_backend_ready(false);
                ui.set_operation_busy(false);
                ui.set_status_message(message.into());
            }
        }
    });
}

fn set_profile_model(ui: &AppWindow, profiles: Vec<UiProfileData>) {
    let model = profiles.into_iter().map(|profile| UiVaultProfile {
        id: profile.id.into(),
        name: profile.name.into(),
        picture_available: profile.picture_available,
    });
    ui.set_vault_profiles(ModelRc::new(VecModel::from_iter(model)));
}

fn publish_quick_panel(panel: slint::Weak<QuickPanel>, event: QuickPanelEvent) {
    let _invoke_result = slint::invoke_from_event_loop(move || {
        let Some(panel) = panel.upgrade() else {
            return;
        };
        match event {
            QuickPanelEvent::SearchResults(entries) => {
                let count = entries.len();
                let model = entries.into_iter().map(|entry| UiEntrySummary {
                    id: entry.id.into(),
                    initial: entry.initial.into(),
                    name: entry.name.into(),
                    account: entry.account.into(),
                    protected_entry: entry.protected_entry,
                    expiry_text: entry.expiry_text.into(),
                    expired: entry.expired,
                    credential_file: entry.credential_file,
                });
                panel.set_results(ModelRc::new(VecModel::from_iter(model)));
                panel.set_result_count(saturating_slint_int(count));
                panel.set_busy(false);
                panel.set_status_text(format!("找到 {count} 个匹配密码档；尚未解密密码。").into());
            }
            QuickPanelEvent::SecondaryChallenge { hint } => {
                panel.set_secondary_hint(hint.into());
                panel.set_secondary_open(true);
                panel.set_busy(false);
                panel.set_status_text("该密码档需要二级密码验证。".into());
            }
            QuickPanelEvent::Revealed { entry_id, password } => {
                panel.set_revealed_id(entry_id.into());
                panel.set_revealed_password(password.into());
                panel.set_secondary_open(false);
                panel.set_secondary_input(SharedString::new());
                panel.set_busy(false);
                panel.set_status_text("密码已临时显示，10 秒后自动隐藏。".into());
            }
            QuickPanelEvent::RevealHidden => {
                panel.set_revealed_id(SharedString::new());
                panel.set_revealed_password(SharedString::new());
                panel.set_secondary_open(false);
                panel.set_secondary_hint(SharedString::new());
                panel.set_secondary_input(SharedString::new());
                panel.set_busy(false);
            }
            QuickPanelEvent::Copied {
                clear_after_seconds,
            } => {
                panel.set_busy(false);
                panel.set_status_text(
                    format!("内容已复制；若未被替换，将在 {clear_after_seconds} 秒后清除剪贴板。")
                        .into(),
                );
            }
            QuickPanelEvent::Saved => {
                clear_quick_panel_view(&panel, true, "密码已加密修改，并写入审计与历史。");
            }
            QuickPanelEvent::Failed(message) => {
                panel.set_revealed_id(SharedString::new());
                panel.set_revealed_password(SharedString::new());
                panel.set_secondary_input(SharedString::new());
                panel.set_busy(false);
                panel.set_status_text(message.into());
            }
        }
    });
}

fn clear_authenticated_view(ui: &AppWindow) {
    ui.invoke_clear_imported_file(false);
    ui.invoke_clear_imported_file(true);
    ui.set_entry_summaries(ModelRc::new(VecModel::from(Vec::<UiEntrySummary>::new())));
    ui.set_entry_count(0);
    ui.set_visible_entry_count(0);
    ui.set_protected_entry_count(0);
    ui.set_expired_entry_count(0);
    ui.set_vault_revision(0);
    ui.set_search_query("".into());
    ui.set_new_entry_open(false);
    ui.set_new_entry_file_name("".into());
    ui.set_master_password_change_open(false);
    clear_reveal_view(ui);
    clear_audit_view(ui);
    clear_generated_password_view(ui);
    clear_edit_view(ui);
    clear_history_view(ui);
    clear_delete_view(ui);
    clear_recovery_view(ui);
}

fn clear_audit_view(ui: &AppWindow) {
    ui.set_audit_events(ModelRc::new(VecModel::from(Vec::<UiAuditEvent>::new())));
    ui.set_visible_audit_event_count(0);
    ui.set_audit_query("".into());
}

fn clear_generated_password_view(ui: &AppWindow) {
    ui.set_generated_password("".into());
    ui.set_generated_password_visible(false);
}

fn clear_reveal_view(ui: &AppWindow) {
    ui.set_revealed_entry_id("".into());
    ui.set_revealed_password("".into());
    ui.set_revealed_credential_file_name("".into());
    ui.set_secondary_open(false);
    ui.set_secondary_entry_id("".into());
    ui.set_secondary_entry_name("".into());
    ui.set_secondary_hint("".into());
}

fn clear_edit_view(ui: &AppWindow) {
    ui.set_edit_open(false);
    ui.set_edit_entry_id("".into());
    ui.set_edit_entry_name("".into());
    ui.set_edit_entry_username("".into());
    ui.set_edit_entry_protected(false);
    ui.set_edit_secondary_hint("".into());
    ui.set_edit_entry_validity_days("".into());
    ui.set_edit_entry_expiry_status("".into());
    ui.set_edit_current_file_name("".into());
    ui.set_edit_entry_file_name("".into());
}

fn clear_history_reveal_view(ui: &AppWindow) {
    ui.set_revealed_history_id("".into());
    ui.set_revealed_history_password("".into());
}

fn clear_history_view(ui: &AppWindow) {
    ui.set_history_open(false);
    ui.set_history_credentials_open(false);
    ui.set_history_entry_id("".into());
    ui.set_history_entry_name("".into());
    ui.set_history_entry_protected(false);
    ui.set_history_secondary_hint("".into());
    ui.set_history_action_mode("".into());
    ui.set_selected_history_id("".into());
    ui.set_history_count(0);
    ui.set_history_summaries(ModelRc::new(VecModel::from(Vec::<UiHistorySummary>::new())));
    clear_history_reveal_view(ui);
}

fn clear_delete_view(ui: &AppWindow) {
    ui.set_delete_open(false);
    ui.set_delete_entry_id("".into());
    ui.set_delete_entry_name("".into());
    ui.set_delete_entry_protected(false);
    ui.set_delete_secondary_hint("".into());
}

fn clear_recovery_view(ui: &AppWindow) {
    ui.set_recovery_credentials_open(false);
    ui.set_recovery_review_open(false);
    ui.set_recovery_current_revision(0);
    ui.set_recovery_selected_revision(0);
    ui.set_recovery_current_entry_count(0);
    ui.set_recovery_selected_entry_count(0);
    ui.set_recovery_current_modified("".into());
    ui.set_recovery_selected_modified("".into());
    ui.set_recovery_relation("".into());
}

fn saturating_slint_int(value: usize) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

fn saturating_slint_revision(value: u64) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

#[cfg(test)]
mod tests {
    use mmp_desktop::EntryId;

    use super::{
        BallPositionV1, clamp_ball_coordinates, opaque_id_text, parse_ball_position,
        parse_entry_id, parse_validity_days, quick_panel_coordinates,
    };

    #[test]
    fn entry_id_text_round_trips_and_rejects_invalid_input() {
        let entry_id = EntryId::from_u128(0x1234);
        assert_eq!(
            parse_entry_id(&opaque_id_text(entry_id.into_bytes())),
            Some(entry_id)
        );
        assert_eq!(parse_entry_id("00000000000000000000000000000000"), None);
        assert_eq!(parse_entry_id("not-an-entry-id"), None);
    }

    #[test]
    fn validity_days_accepts_custom_range_and_blank_permanent_value() {
        assert_eq!(parse_validity_days(""), Ok(None));
        assert_eq!(parse_validity_days(" 90 "), Ok(Some(90)));
        assert!(parse_validity_days("0").is_err());
        assert!(parse_validity_days("3651").is_err());
        assert!(parse_validity_days("九十").is_err());
    }

    #[test]
    fn quick_panel_stays_inside_the_current_monitor() {
        assert_eq!(
            quick_panel_coordinates(1_850, 1_000, 1.0, Some((0, 0, 1_920, 1_080))),
            (1_410, 512)
        );
        assert_eq!(quick_panel_coordinates(20, 30, 1.0, None), (86, 30));
    }

    #[test]
    fn floating_ball_state_is_strict_and_clamped() {
        assert_eq!(
            parse_ball_position("MMPBALL1 -1920 0 1800 140 1250\n"),
            Some(BallPositionV1 {
                monitor_x: -1920,
                monitor_y: 0,
                offset_x: 1800,
                offset_y: 140,
                scale_milli: 1250,
            })
        );
        assert_eq!(parse_ball_position("MMPBALL1 0 0 20 20 0 extra"), None);
        assert_eq!(
            clamp_ball_coordinates(3_000, -50, 1.0, (0, 0, 1_920, 1_080)),
            (1_856, 8)
        );
    }
}
