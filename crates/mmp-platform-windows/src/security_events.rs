use core::ffi::c_void;
use core::ptr::{null, null_mut};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender, TryRecvError};
use std::thread::{self, JoinHandle};

use mmp_domain::{LockReason, SecurityEventLockTarget};
use windows_sys::Win32::Foundation::{
    ERROR_CLASS_ALREADY_EXISTS, GetLastError, HWND, LPARAM, LRESULT, WPARAM,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::RemoteDesktop::{
    NOTIFY_FOR_THIS_SESSION, WTSRegisterSessionNotification, WTSUnRegisterSessionNotification,
};
use windows_sys::Win32::System::Threading::GetCurrentThreadId;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CREATESTRUCTW, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GWLP_USERDATA,
    GetMessageW, GetWindowLongPtrW, MSG, PBT_APMSUSPEND, PostQuitMessage, PostThreadMessageW,
    RegisterClassW, SetWindowLongPtrW, TranslateMessage, UnregisterClassW, WM_CLOSE, WM_DESTROY,
    WM_NCCREATE, WM_NCDESTROY, WM_POWERBROADCAST, WM_QUERYENDSESSION, WM_QUIT,
    WM_WTSSESSION_CHANGE, WNDCLASSW, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_POPUP,
    WTS_CONSOLE_DISCONNECT, WTS_REMOTE_DISCONNECT, WTS_SESSION_LOCK, WTS_SESSION_LOGOFF,
};

use crate::WindowsClipboardOwner;

const WINDOW_CLASS_NAME: &str = "CipherNest.SecurityEventMonitor.v1";

/// Maps a Windows message to a conservative lock reason.
///
/// Resume, unlock, connect, and logon events intentionally return `None`: an operating-system event
/// may lower authority, but it never restores vault keys or authorization.
#[must_use]
pub const fn lock_reason_for_windows_message(message: u32, wparam: usize) -> Option<LockReason> {
    match message {
        WM_POWERBROADCAST if wparam as u32 == PBT_APMSUSPEND => Some(LockReason::SystemSleep),
        WM_WTSSESSION_CHANGE if wparam as u32 == WTS_SESSION_LOCK => {
            Some(LockReason::WorkstationLocked)
        }
        WM_WTSSESSION_CHANGE
            if wparam as u32 == WTS_CONSOLE_DISCONNECT
                || wparam as u32 == WTS_REMOTE_DISCONNECT
                || wparam as u32 == WTS_SESSION_LOGOFF =>
        {
            Some(LockReason::UserSwitch)
        }
        WM_QUERYENDSESSION => Some(LockReason::ApplicationExit),
        _ => None,
    }
}

/// Applies one raw Windows security message to a typed application lock target.
///
/// This function also provides a deterministic seam for message-mapping tests and for desktop
/// shells that already own a suitable top-level HWND.
pub fn dispatch_security_message<T>(target: &mut T, message: u32, wparam: usize) -> bool
where
    T: SecurityEventLockTarget,
{
    let Some(reason) = lock_reason_for_windows_message(message, wparam) else {
        return false;
    };
    target.lock_for_security_event(reason);
    true
}

/// Failure while starting the Windows security-event listener.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WindowsSecurityEventMonitorError {
    /// The operating system refused to create the listener thread.
    ThreadSpawnFailed,
    /// The worker stopped before reporting startup status.
    StartupChannelClosed,
    /// Registering the hidden top-level window class failed.
    WindowClassRegistrationFailed(u32),
    /// Creating the hidden top-level listener window failed.
    ListenerWindowCreationFailed(u32),
    /// Registering for current-session WTS notifications failed.
    SessionNotificationRegistrationFailed(u32),
}

/// Result of draining queued security events into the application state machine.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SecurityEventDrainReport {
    /// Number of operating-system events applied during this drain.
    pub applied_events: usize,
    /// Whether monitor disconnection forced one additional `SecurityFailure` lock.
    pub monitor_disconnected: bool,
}

/// Background Windows message listener for lock, disconnect, logoff, suspend, and shutdown.
///
/// The desktop shell should call [`Self::drain_into`] from its event loop. If the listener thread
/// disappears, the first subsequent drain forces a `SecurityFailure` lock.
#[derive(Debug)]
pub struct WindowsSecurityEventMonitor {
    receiver: Receiver<LockReason>,
    thread_id: u32,
    window_handle: isize,
    worker: Option<JoinHandle<()>>,
    disconnected_reported: bool,
}

#[derive(Clone, Copy, Debug)]
struct ListenerReady {
    thread_id: u32,
    window_handle: isize,
}

impl WindowsSecurityEventMonitor {
    /// Starts a hidden top-level listener window on a dedicated message thread.
    pub fn start() -> Result<Self, WindowsSecurityEventMonitorError> {
        let (event_sender, event_receiver) = mpsc::channel();
        let (ready_sender, ready_receiver) = mpsc::sync_channel(1);
        let worker = thread::Builder::new()
            .name("mmp-windows-security-events".into())
            .spawn(move || run_message_thread(event_sender, ready_sender))
            .map_err(|_| WindowsSecurityEventMonitorError::ThreadSpawnFailed)?;

        match ready_receiver.recv() {
            Ok(Ok(listener)) => Ok(Self {
                receiver: event_receiver,
                thread_id: listener.thread_id,
                window_handle: listener.window_handle,
                worker: Some(worker),
                disconnected_reported: false,
            }),
            Ok(Err(error)) => {
                let _worker_result = worker.join();
                Err(error)
            }
            Err(_) => {
                let _worker_result = worker.join();
                Err(WindowsSecurityEventMonitorError::StartupChannelClosed)
            }
        }
    }

    /// Returns an opaque live window suitable as the owner for synchronous clipboard publication.
    #[must_use]
    pub const fn clipboard_owner(&self) -> WindowsClipboardOwner {
        WindowsClipboardOwner::from_window_handle(self.window_handle)
    }

    /// Drains all pending events into the unique application session state machine.
    #[must_use]
    pub fn drain_into<T>(&mut self, target: &mut T) -> SecurityEventDrainReport
    where
        T: SecurityEventLockTarget,
    {
        let mut report = SecurityEventDrainReport::default();
        loop {
            match self.receiver.try_recv() {
                Ok(reason) => {
                    target.lock_for_security_event(reason);
                    report.applied_events = report.applied_events.saturating_add(1);
                }
                Err(TryRecvError::Empty) => return report,
                Err(TryRecvError::Disconnected) => {
                    if !self.disconnected_reported {
                        target.lock_for_security_event(LockReason::SecurityFailure);
                        self.disconnected_reported = true;
                        report.monitor_disconnected = true;
                    }
                    return report;
                }
            }
        }
    }
}

impl Drop for WindowsSecurityEventMonitor {
    fn drop(&mut self) {
        // SAFETY: Both IDs were reported by the worker after creating its message queue and listener
        // window. If the window already closed, the thread-level WM_QUIT is a best-effort fallback.
        let posted = unsafe {
            windows_sys::Win32::UI::WindowsAndMessaging::PostMessageW(
                self.window_handle as HWND,
                WM_CLOSE,
                0,
                0,
            )
        };
        if posted == 0 {
            // SAFETY: Failure only means the worker has already stopped or its queue is unavailable.
            let _posted = unsafe { PostThreadMessageW(self.thread_id, WM_QUIT, 0, 0) };
        }
        if let Some(worker) = self.worker.take() {
            let _worker_result = worker.join();
        }
    }
}

struct WindowContext {
    events: Sender<LockReason>,
}

fn wide_null(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(core::iter::once(0)).collect()
}

fn last_error() -> u32 {
    // SAFETY: GetLastError has no pointer arguments and reads calling-thread state.
    unsafe { GetLastError() }
}

fn run_message_thread(
    events: Sender<LockReason>,
    ready: SyncSender<Result<ListenerReady, WindowsSecurityEventMonitorError>>,
) {
    let class_name = wide_null(WINDOW_CLASS_NAME);
    // SAFETY: A null module name requests the module handle of the current executable.
    let instance = unsafe { GetModuleHandleW(null()) };
    let window_class = WNDCLASSW {
        style: 0,
        lpfnWndProc: Some(monitor_window_proc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: instance,
        hIcon: null_mut(),
        hCursor: null_mut(),
        hbrBackground: null_mut(),
        lpszMenuName: null(),
        lpszClassName: class_name.as_ptr(),
    };

    // SAFETY: `window_class` and its class-name buffer remain valid during this call.
    let atom = unsafe { RegisterClassW(&window_class) };
    if atom == 0 {
        let error = last_error();
        if error != ERROR_CLASS_ALREADY_EXISTS {
            let _ready_result = ready.send(Err(
                WindowsSecurityEventMonitorError::WindowClassRegistrationFailed(error),
            ));
            return;
        }
    }

    let context = Box::new(WindowContext { events });
    let context_pointer = Box::into_raw(context);
    // SAFETY: The registered class uses `monitor_window_proc`. `context_pointer` remains allocated
    // until after the window is destroyed, and the window is deliberately created without
    // WS_VISIBLE so it never appears or accepts user input.
    let window = unsafe {
        CreateWindowExW(
            WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
            class_name.as_ptr(),
            null(),
            WS_POPUP,
            0,
            0,
            0,
            0,
            null_mut(),
            null_mut(),
            instance,
            context_pointer.cast::<c_void>(),
        )
    };
    if window.is_null() {
        let error = last_error();
        // SAFETY: Window creation failed, so the raw pointer was not retained by a live window.
        let _context = unsafe { Box::from_raw(context_pointer) };
        // SAFETY: The class name and instance match the registration attempt above.
        let _unregistered = unsafe { UnregisterClassW(class_name.as_ptr(), instance) };
        let _ready_result = ready.send(Err(
            WindowsSecurityEventMonitorError::ListenerWindowCreationFailed(error),
        ));
        return;
    }

    // SAFETY: `window` is a live top-level window owned by this thread.
    if unsafe { WTSRegisterSessionNotification(window, NOTIFY_FOR_THIS_SESSION) } == 0 {
        let error = last_error();
        // SAFETY: The window belongs to this thread and is still live.
        let _destroyed = unsafe { DestroyWindow(window) };
        // SAFETY: Window destruction has completed, so the callback will no longer dereference it.
        let _context = unsafe { Box::from_raw(context_pointer) };
        // SAFETY: The class name and instance match the registration attempt above.
        let _unregistered = unsafe { UnregisterClassW(class_name.as_ptr(), instance) };
        let _ready_result = ready.send(Err(
            WindowsSecurityEventMonitorError::SessionNotificationRegistrationFailed(error),
        ));
        return;
    }

    // SAFETY: Called from the worker thread whose ID is requested.
    let thread_id = unsafe { GetCurrentThreadId() };
    if ready
        .send(Ok(ListenerReady {
            thread_id,
            window_handle: window as isize,
        }))
        .is_err()
    {
        cleanup_window(window, context_pointer, &class_name, instance);
        return;
    }

    let mut message = MSG::default();
    loop {
        // SAFETY: `message` points to initialized writable storage; null HWND requests all messages
        // owned by this thread.
        let result = unsafe { GetMessageW(&mut message, null_mut(), 0, 0) };
        if result == -1 {
            // A dead monitor must lower authority even though no Windows event could be decoded.
            // The receiver may already be gone; ignoring send failure is safe.
            // SAFETY is not needed for channel delivery.
            let context = unsafe { &*context_pointer };
            let _sent = context.events.send(LockReason::SecurityFailure);
            break;
        }
        if result == 0 {
            break;
        }
        // SAFETY: `message` was populated by GetMessageW.
        unsafe {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }

    cleanup_window(window, context_pointer, &class_name, instance);
}

fn cleanup_window(
    window: HWND,
    context_pointer: *mut WindowContext,
    class_name: &[u16],
    instance: *mut c_void,
) {
    // SAFETY: Cleanup runs on the window-owning thread after successful WTS registration.
    unsafe {
        WTSUnRegisterSessionNotification(window);
        DestroyWindow(window);
        let _context = Box::from_raw(context_pointer);
        UnregisterClassW(class_name.as_ptr(), instance);
    }
}

unsafe extern "system" fn monitor_window_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if message == WM_NCCREATE {
        // SAFETY: Windows defines lParam for WM_NCCREATE as a valid CREATESTRUCTW pointer for the
        // duration of this callback. lpCreateParams is the WindowContext passed to CreateWindowExW.
        let create = unsafe { &*(lparam as *const CREATESTRUCTW) };
        let context = create.lpCreateParams.cast::<WindowContext>();
        // SAFETY: Storing the process-local pointer in the live window's user-data slot.
        unsafe { SetWindowLongPtrW(window, GWLP_USERDATA, context as isize) };
    }

    // SAFETY: Reading the user-data slot of the live window is valid for any message.
    let context_pointer = unsafe { GetWindowLongPtrW(window, GWLP_USERDATA) } as *mut WindowContext;
    if !context_pointer.is_null()
        && let Some(reason) = lock_reason_for_windows_message(message, wparam)
    {
        // SAFETY: The pointer remains allocated until after DestroyWindow returns on this thread.
        let context = unsafe { &*context_pointer };
        let _sent = context.events.send(reason);

        if message == WM_QUERYENDSESSION || message == WM_POWERBROADCAST {
            return 1;
        }
        return 0;
    }

    match message {
        WM_CLOSE => {
            // SAFETY: Cleanup remains centralized after GetMessageW returns.
            unsafe { PostQuitMessage(0) };
            0
        }
        WM_DESTROY => {
            // SAFETY: Posts WM_QUIT to this window thread's queue.
            unsafe { PostQuitMessage(0) };
            0
        }
        WM_NCDESTROY => {
            // SAFETY: Prevents any later message from observing the context pointer.
            unsafe { SetWindowLongPtrW(window, GWLP_USERDATA, 0) };
            // SAFETY: Unhandled window cleanup is delegated to the system default procedure.
            unsafe { DefWindowProcW(window, message, wparam, lparam) }
        }
        _ => {
            // SAFETY: All unhandled messages must be passed through unchanged.
            unsafe { DefWindowProcW(window, message, wparam, lparam) }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use mmp_domain::{LockReason, SecurityEventLockTarget};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        PBT_APMRESUMEAUTOMATIC, PBT_APMSUSPEND, WM_POWERBROADCAST, WM_QUERYENDSESSION,
        WM_WTSSESSION_CHANGE, WTS_CONSOLE_DISCONNECT, WTS_REMOTE_DISCONNECT, WTS_SESSION_LOCK,
        WTS_SESSION_LOGOFF, WTS_SESSION_UNLOCK,
    };

    use super::{
        WindowsSecurityEventMonitor, dispatch_security_message, lock_reason_for_windows_message,
    };

    #[derive(Debug, Default)]
    struct RecordingTarget {
        reasons: Vec<LockReason>,
    }

    impl SecurityEventLockTarget for RecordingTarget {
        fn lock_for_security_event(&mut self, reason: LockReason) {
            self.reasons.push(reason);
        }
    }

    #[test]
    fn maps_authority_lowering_windows_messages() {
        let cases = [
            (
                WM_WTSSESSION_CHANGE,
                WTS_SESSION_LOCK as usize,
                LockReason::WorkstationLocked,
            ),
            (
                WM_WTSSESSION_CHANGE,
                WTS_CONSOLE_DISCONNECT as usize,
                LockReason::UserSwitch,
            ),
            (
                WM_WTSSESSION_CHANGE,
                WTS_REMOTE_DISCONNECT as usize,
                LockReason::UserSwitch,
            ),
            (
                WM_WTSSESSION_CHANGE,
                WTS_SESSION_LOGOFF as usize,
                LockReason::UserSwitch,
            ),
            (
                WM_POWERBROADCAST,
                PBT_APMSUSPEND as usize,
                LockReason::SystemSleep,
            ),
            (WM_QUERYENDSESSION, 0, LockReason::ApplicationExit),
        ];

        for (message, wparam, expected) in cases {
            assert_eq!(
                lock_reason_for_windows_message(message, wparam),
                Some(expected)
            );
        }
    }

    #[test]
    fn never_unlocks_on_resume_or_session_unlock() {
        assert_eq!(
            lock_reason_for_windows_message(WM_POWERBROADCAST, PBT_APMRESUMEAUTOMATIC as usize,),
            None
        );
        assert_eq!(
            lock_reason_for_windows_message(WM_WTSSESSION_CHANGE, WTS_SESSION_UNLOCK as usize,),
            None
        );
    }

    #[test]
    fn dispatcher_reaches_typed_lock_target() {
        let mut target = RecordingTarget::default();

        assert!(dispatch_security_message(
            &mut target,
            WM_WTSSESSION_CHANGE,
            WTS_SESSION_LOCK as usize,
        ));
        assert_eq!(target.reasons, vec![LockReason::WorkstationLocked]);
    }

    #[test]
    fn disconnected_monitor_forces_security_failure_once() {
        let (sender, receiver) = mpsc::channel();
        drop(sender);
        let mut monitor = WindowsSecurityEventMonitor {
            receiver,
            thread_id: 0,
            window_handle: 0,
            worker: None,
            disconnected_reported: false,
        };
        let mut target = RecordingTarget::default();

        let first = monitor.drain_into(&mut target);
        let second = monitor.drain_into(&mut target);

        assert!(first.monitor_disconnected);
        assert!(!second.monitor_disconnected);
        assert_eq!(target.reasons, vec![LockReason::SecurityFailure]);
    }

    #[test]
    #[ignore = "requires an interactive Windows session with WTS services"]
    fn native_monitor_delivers_lock_message_and_stops() {
        use std::thread;
        use std::time::{Duration, Instant};
        use windows_sys::Win32::Foundation::HWND;
        use windows_sys::Win32::UI::WindowsAndMessaging::PostMessageW;

        let mut monitor = match WindowsSecurityEventMonitor::start() {
            Ok(monitor) => monitor,
            Err(error) => panic!("native Windows monitor failed to start: {error:?}"),
        };
        // SAFETY: The native monitor reported this live HWND after WTS registration completed.
        let posted = unsafe {
            PostMessageW(
                monitor.window_handle as HWND,
                WM_WTSSESSION_CHANGE,
                WTS_SESSION_LOCK as usize,
                0,
            )
        };
        assert_ne!(posted, 0);

        let mut target = RecordingTarget::default();
        let deadline = Instant::now() + Duration::from_secs(1);
        while target.reasons.is_empty() && Instant::now() < deadline {
            let _report = monitor.drain_into(&mut target);
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(target.reasons, vec![LockReason::WorkstationLocked]);

        drop(monitor);
    }
}
