use core::fmt;
use core::ptr::{copy_nonoverlapping, null_mut, write_bytes};
use core::slice;
use std::time::{Duration, Instant};

use mmp_crypto::{
    CryptoError, SecretBytes, SecretKey, compute_clipboard_content_mac, generate_secret_key,
    verify_clipboard_content_mac,
};
use mmp_domain::{CryptographicRandomSource, MonotonicTime};
use windows_sys::Win32::Foundation::{GetLastError, GlobalFree, HANDLE, HGLOBAL, HWND};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, GetClipboardSequenceNumber, OpenClipboard,
    RegisterClipboardFormatW, SetClipboardData,
};
use windows_sys::Win32::System::Memory::{
    GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock,
};
use windows_sys::Win32::System::Ole::CF_UNICODETEXT;
use zeroize::{Zeroize, Zeroizing};

use crate::WindowsCngRandomSource;

const OWNERSHIP_MARKER_LENGTH: usize = 16;
const CONTENT_MAC_LENGTH: usize = 32;
const MAX_CLIPBOARD_STORAGE_BYTES: usize = 256 * 1024;
const MIN_CLEAR_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CLEAR_TIMEOUT: Duration = Duration::from_secs(600);
const MARKER_FORMAT_NAME: &str = "CipherNest.ConditionalClipboard.v1";
const MONITOR_EXCLUSION_FORMAT_NAME: &str = "ExcludeClipboardContentFromMonitorProcessing";

/// Opaque valid window used by `OpenClipboard` when CipherNest publishes data.
///
/// Only the Windows platform crate can construct this value. The desktop runtime obtains it from
/// the already-running hidden security-event window, whose lifetime encloses the clipboard adapter.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct WindowsClipboardOwner {
    window_handle: isize,
}

impl WindowsClipboardOwner {
    pub(crate) const fn from_window_handle(window_handle: isize) -> Self {
        Self { window_handle }
    }

    fn as_hwnd(self) -> HWND {
        self.window_handle as HWND
    }
}

impl fmt::Debug for WindowsClipboardOwner {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("WindowsClipboardOwner(..)")
    }
}

/// Validates the bounded clipboard-clear policy without opening or changing the clipboard.
pub fn validate_clipboard_clear_timeout(
    clear_after: Duration,
) -> Result<(), ConditionalClipboardError> {
    if (MIN_CLEAR_TIMEOUT..=MAX_CLEAR_TIMEOUT).contains(&clear_after) {
        Ok(())
    } else {
        Err(ConditionalClipboardError::InvalidClearTimeout)
    }
}

/// Windows operation that failed while accessing the clipboard.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClipboardOperation {
    /// Registering the private ownership-marker format.
    RegisterOwnershipFormat,
    /// Registering Windows' history/cloud-monitor exclusion format.
    RegisterMonitorExclusionFormat,
    /// Allocating movable global memory for a clipboard format.
    AllocateGlobalMemory,
    /// Locking allocated global memory.
    LockGlobalMemory,
    /// Opening the process-wide clipboard.
    Open,
    /// Emptying the process-wide clipboard.
    Empty,
    /// Publishing UTF-16 text.
    SetUnicodeText,
    /// Publishing the private ownership marker.
    SetOwnershipMarker,
    /// Publishing Windows' history/cloud-monitor exclusion value.
    SetMonitorExclusion,
}

/// Failure from the conditional Windows clipboard boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConditionalClipboardError {
    /// The requested clear timeout is outside the accepted 5–600 second range.
    InvalidClearTimeout,
    /// The supplied secret is not valid UTF-8 text.
    InvalidUtf8,
    /// Windows text clipboard formats cannot faithfully represent an embedded NUL character.
    EmbeddedNull,
    /// Random ownership or fingerprint key generation failed.
    CryptographicFailure(CryptoError),
    /// The Windows API failed. The numeric value is the immediate `GetLastError` result.
    WindowsApiFailure {
        /// Operation that failed.
        operation: ClipboardOperation,
        /// Windows error code, which can be zero for APIs that do not define one.
        error_code: u32,
    },
}

/// Non-secret acknowledgement that a conditional clipboard clear was scheduled.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClipboardWriteReceipt {
    clear_after: Duration,
}

impl ClipboardWriteReceipt {
    /// Configured delay before the first conditional-clear attempt.
    #[must_use]
    pub const fn clear_after(self) -> Duration {
        self.clear_after
    }
}

/// Result of one conditional-clear check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConditionalClipboardClearOutcome {
    /// No CipherNest clipboard write is awaiting cleanup.
    NothingPending,
    /// The configured deadline has not elapsed.
    NotDue,
    /// The owned text was still present and the clipboard was cleared.
    Cleared,
    /// Another clipboard write occurred or the content/marker no longer matched; nothing was erased.
    ClipboardChanged,
}

trait ClipboardClock {
    fn now(&self) -> MonotonicTime;
}

#[derive(Debug)]
struct SystemClipboardClock {
    origin: Instant,
}

impl SystemClipboardClock {
    fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl ClipboardClock for SystemClipboardClock {
    fn now(&self) -> MonotonicTime {
        let milliseconds = u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        MonotonicTime::from_millis(milliseconds)
    }
}

trait ClipboardBackend {
    fn replace_text(
        &mut self,
        text: &str,
        ownership_marker: &[u8; OWNERSHIP_MARKER_LENGTH],
    ) -> Result<u32, ConditionalClipboardError>;

    fn clear_if_matches(
        &mut self,
        expected_sequence: u32,
        ownership_marker: &[u8; OWNERSHIP_MARKER_LENGTH],
        fingerprint_key: &SecretKey,
        expected_content_mac: &[u8; CONTENT_MAC_LENGTH],
    ) -> Result<bool, ConditionalClipboardError>;
}

struct PendingClipboardClear {
    sequence_number: u32,
    ownership_marker: [u8; OWNERSHIP_MARKER_LENGTH],
    fingerprint_key: SecretKey,
    content_mac: [u8; CONTENT_MAC_LENGTH],
    clear_at: MonotonicTime,
}

impl fmt::Debug for PendingClipboardClear {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PendingClipboardClear")
            .field("content", &"[REDACTED]")
            .field("clear_at", &self.clear_at)
            .finish_non_exhaustive()
    }
}

impl Drop for PendingClipboardClear {
    fn drop(&mut self) {
        self.ownership_marker.zeroize();
        self.content_mac.zeroize();
    }
}

struct ConditionalClipboardController<B, C, R> {
    backend: B,
    clock: C,
    random: R,
    pending: Option<PendingClipboardClear>,
}

impl<B, C, R> ConditionalClipboardController<B, C, R>
where
    B: ClipboardBackend,
    C: ClipboardClock,
    R: CryptographicRandomSource,
{
    fn new(backend: B, clock: C, random: R) -> Self {
        Self {
            backend,
            clock,
            random,
            pending: None,
        }
    }

    fn write_secret(
        &mut self,
        secret: &SecretBytes,
        clear_after: Duration,
    ) -> Result<ClipboardWriteReceipt, ConditionalClipboardError> {
        validate_clipboard_clear_timeout(clear_after)?;
        let clear_at = self
            .clock
            .now()
            .checked_add(clear_after)
            .ok_or(ConditionalClipboardError::InvalidClearTimeout)?;
        let text = core::str::from_utf8(secret.expose_secret())
            .map_err(|_| ConditionalClipboardError::InvalidUtf8)?;
        if text.contains('\0') {
            return Err(ConditionalClipboardError::EmbeddedNull);
        }

        let fingerprint_key = generate_secret_key(&mut self.random)
            .map_err(ConditionalClipboardError::CryptographicFailure)?;
        let content_mac = compute_clipboard_content_mac(&fingerprint_key, text.as_bytes())
            .map_err(ConditionalClipboardError::CryptographicFailure)?;
        let mut ownership_marker = [0_u8; OWNERSHIP_MARKER_LENGTH];
        self.random.fill_bytes(&mut ownership_marker).map_err(|_| {
            ConditionalClipboardError::CryptographicFailure(CryptoError::RandomSourceFailed)
        })?;
        if ownership_marker.iter().all(|byte| *byte == 0) {
            return Err(ConditionalClipboardError::CryptographicFailure(
                CryptoError::RandomSourceFailed,
            ));
        }

        let sequence_number = self.backend.replace_text(text, &ownership_marker)?;
        self.pending = Some(PendingClipboardClear {
            sequence_number,
            ownership_marker,
            fingerprint_key,
            content_mac,
            clear_at,
        });
        Ok(ClipboardWriteReceipt { clear_after })
    }

    fn clear_if_due(
        &mut self,
    ) -> Result<ConditionalClipboardClearOutcome, ConditionalClipboardError> {
        let Some(pending) = self.pending.as_ref() else {
            return Ok(ConditionalClipboardClearOutcome::NothingPending);
        };
        if self.clock.now() < pending.clear_at {
            return Ok(ConditionalClipboardClearOutcome::NotDue);
        }
        self.clear_pending_if_owned()
    }

    fn clear_now_if_owned(
        &mut self,
    ) -> Result<ConditionalClipboardClearOutcome, ConditionalClipboardError> {
        let Some(pending) = self.pending.as_mut() else {
            return Ok(ConditionalClipboardClearOutcome::NothingPending);
        };
        pending.clear_at = self.clock.now();
        self.clear_pending_if_owned()
    }

    fn clear_pending_if_owned(
        &mut self,
    ) -> Result<ConditionalClipboardClearOutcome, ConditionalClipboardError> {
        let pending = self
            .pending
            .as_ref()
            .ok_or(ConditionalClipboardError::InvalidClearTimeout)?;
        let cleared = self.backend.clear_if_matches(
            pending.sequence_number,
            &pending.ownership_marker,
            &pending.fingerprint_key,
            &pending.content_mac,
        )?;
        self.pending = None;
        if cleared {
            Ok(ConditionalClipboardClearOutcome::Cleared)
        } else {
            Ok(ConditionalClipboardClearOutcome::ClipboardChanged)
        }
    }

    fn has_pending_clear(&self) -> bool {
        self.pending.is_some()
    }
}

impl<B, C, R> fmt::Debug for ConditionalClipboardController<B, C, R> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ConditionalClipboardController")
            .field("pending", &self.pending)
            .finish_non_exhaustive()
    }
}

/// Windows clipboard adapter that retains only a random keyed fingerprint, never a plaintext copy.
///
/// Call [`Self::clear_if_due`] from the desktop event loop. Lock/suspend/exit paths should call
/// [`Self::clear_now_if_owned`]; a transient busy error keeps the cleanup pending for a later tick.
pub struct WindowsConditionalClipboard {
    inner: ConditionalClipboardController<
        WindowsClipboardBackend,
        SystemClipboardClock,
        WindowsCngRandomSource,
    >,
}

impl WindowsConditionalClipboard {
    /// Creates an empty conditional-clear controller without opening the clipboard.
    #[must_use]
    pub fn new(owner: WindowsClipboardOwner) -> Self {
        Self {
            inner: ConditionalClipboardController::new(
                WindowsClipboardBackend::new(owner),
                SystemClipboardClock::new(),
                WindowsCngRandomSource,
            ),
        }
    }

    /// Writes one UTF-8 text secret as `CF_UNICODETEXT` and schedules a conditional clear.
    pub fn write_secret(
        &mut self,
        secret: &SecretBytes,
        clear_after: Duration,
    ) -> Result<ClipboardWriteReceipt, ConditionalClipboardError> {
        self.inner.write_secret(secret, clear_after)
    }

    /// Checks the deadline and conditionally clears only the still-owned, byte-equivalent text.
    pub fn clear_if_due(
        &mut self,
    ) -> Result<ConditionalClipboardClearOutcome, ConditionalClipboardError> {
        self.inner.clear_if_due()
    }

    /// Immediately attempts the same ownership/content check, regardless of the deadline.
    pub fn clear_now_if_owned(
        &mut self,
    ) -> Result<ConditionalClipboardClearOutcome, ConditionalClipboardError> {
        self.inner.clear_now_if_owned()
    }

    /// Whether a successful write is still awaiting a clear or change observation.
    #[must_use]
    pub fn has_pending_clear(&self) -> bool {
        self.inner.has_pending_clear()
    }
}

impl fmt::Debug for WindowsConditionalClipboard {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WindowsConditionalClipboard")
            .field("state", &self.inner)
            .finish_non_exhaustive()
    }
}

impl Drop for WindowsConditionalClipboard {
    fn drop(&mut self) {
        let _result = self.clear_now_if_owned();
    }
}

struct WindowsClipboardBackend {
    owner: WindowsClipboardOwner,
    marker_format: Option<u32>,
    monitor_exclusion_format: Option<u32>,
}

impl WindowsClipboardBackend {
    const fn new(owner: WindowsClipboardOwner) -> Self {
        Self {
            owner,
            marker_format: None,
            monitor_exclusion_format: None,
        }
    }

    fn registered_format(
        cached: &mut Option<u32>,
        name: &str,
        operation: ClipboardOperation,
    ) -> Result<u32, ConditionalClipboardError> {
        if let Some(format) = *cached {
            return Ok(format);
        }
        let format_name: Vec<u16> = name.encode_utf16().chain([0]).collect();
        // SAFETY: `format_name` is NUL-terminated and remains alive for the call.
        let format = unsafe { RegisterClipboardFormatW(format_name.as_ptr()) };
        if format == 0 {
            return Err(last_windows_error(operation));
        }
        *cached = Some(format);
        Ok(format)
    }

    fn marker_format(&mut self) -> Result<u32, ConditionalClipboardError> {
        Self::registered_format(
            &mut self.marker_format,
            MARKER_FORMAT_NAME,
            ClipboardOperation::RegisterOwnershipFormat,
        )
    }

    fn monitor_exclusion_format(&mut self) -> Result<u32, ConditionalClipboardError> {
        Self::registered_format(
            &mut self.monitor_exclusion_format,
            MONITOR_EXCLUSION_FORMAT_NAME,
            ClipboardOperation::RegisterMonitorExclusionFormat,
        )
    }
}

impl ClipboardBackend for WindowsClipboardBackend {
    fn replace_text(
        &mut self,
        text: &str,
        ownership_marker: &[u8; OWNERSHIP_MARKER_LENGTH],
    ) -> Result<u32, ConditionalClipboardError> {
        let marker_format = self.marker_format()?;
        let monitor_exclusion_format = self.monitor_exclusion_format()?;
        let wide_text = Zeroizing::new(text.encode_utf16().chain([0]).collect::<Vec<_>>());
        let mut text_memory = OwnedGlobalMemory::from_u16(&wide_text)?;
        let mut marker_memory = OwnedGlobalMemory::from_bytes(ownership_marker)?;
        let mut exclusion_memory = OwnedGlobalMemory::from_bytes(&0_u32.to_ne_bytes())?;
        let _open_clipboard = OpenClipboardGuard::open(self.owner)?;
        // SAFETY: the clipboard is open on this thread.
        if unsafe { EmptyClipboard() } == 0 {
            return Err(last_windows_error(ClipboardOperation::Empty));
        }
        if let Err(error) = publish_clipboard_memory(
            monitor_exclusion_format,
            &mut exclusion_memory,
            ClipboardOperation::SetMonitorExclusion,
        ) {
            // SAFETY: the clipboard remains open and this removes any partially published formats.
            let _cleared = unsafe { EmptyClipboard() };
            return Err(error);
        }
        if let Err(error) = publish_clipboard_memory(
            marker_format,
            &mut marker_memory,
            ClipboardOperation::SetOwnershipMarker,
        ) {
            // SAFETY: the clipboard remains open and this removes the exclusion format.
            let _cleared = unsafe { EmptyClipboard() };
            return Err(error);
        }
        if let Err(error) = publish_clipboard_memory(
            u32::from(CF_UNICODETEXT),
            &mut text_memory,
            ClipboardOperation::SetUnicodeText,
        ) {
            // SAFETY: the clipboard remains open. This removes the already-published policy and
            // marker rather than leaving a partial clipboard item.
            let _cleared = unsafe { EmptyClipboard() };
            return Err(error);
        }
        drop(_open_clipboard);
        // SAFETY: this read-only API has no pointer preconditions.
        Ok(unsafe { GetClipboardSequenceNumber() })
    }

    fn clear_if_matches(
        &mut self,
        expected_sequence: u32,
        ownership_marker: &[u8; OWNERSHIP_MARKER_LENGTH],
        fingerprint_key: &SecretKey,
        expected_content_mac: &[u8; CONTENT_MAC_LENGTH],
    ) -> Result<bool, ConditionalClipboardError> {
        // SAFETY: this read-only API has no pointer preconditions.
        if unsafe { GetClipboardSequenceNumber() } != expected_sequence {
            return Ok(false);
        }
        let marker_format = self.marker_format()?;
        let _open_clipboard = OpenClipboardGuard::open(self.owner)?;
        // Recheck while the clipboard is exclusively open to close the change-before-open race.
        // SAFETY: this read-only API has no pointer preconditions.
        if unsafe { GetClipboardSequenceNumber() } != expected_sequence {
            return Ok(false);
        }
        // SAFETY: the clipboard is open. Null/malformed handles are treated as changed content.
        let marker_matches = unsafe {
            clipboard_bytes(marker_format, OWNERSHIP_MARKER_LENGTH)
                .is_some_and(|bytes| bytes.as_slice() == ownership_marker)
        };
        if !marker_matches {
            return Ok(false);
        }
        // SAFETY: the clipboard is open. Invalid/malformed UTF-16 is treated as changed content.
        let Some(current_text) = (unsafe { clipboard_unicode_text() }) else {
            return Ok(false);
        };
        if verify_clipboard_content_mac(
            fingerprint_key,
            current_text.as_bytes(),
            expected_content_mac,
        )
        .is_err()
        {
            return Ok(false);
        }
        // SAFETY: the clipboard remains exclusively open on this thread.
        if unsafe { EmptyClipboard() } == 0 {
            return Err(last_windows_error(ClipboardOperation::Empty));
        }
        Ok(true)
    }
}

fn publish_clipboard_memory(
    format: u32,
    memory: &mut OwnedGlobalMemory,
    operation: ClipboardOperation,
) -> Result<(), ConditionalClipboardError> {
    // SAFETY: callers hold the clipboard open and provide a movable HGLOBAL. Windows takes
    // ownership only after a non-null result.
    if unsafe { SetClipboardData(format, memory.handle()) }.is_null() {
        Err(last_windows_error(operation))
    } else {
        memory.release_to_clipboard();
        Ok(())
    }
}

struct OpenClipboardGuard;

impl OpenClipboardGuard {
    fn open(owner: WindowsClipboardOwner) -> Result<Self, ConditionalClipboardError> {
        // SAFETY: the opaque owner comes from the live hidden Windows security-event window.
        if unsafe { OpenClipboard(owner.as_hwnd()) } == 0 {
            return Err(last_windows_error(ClipboardOperation::Open));
        }
        Ok(Self)
    }
}

impl Drop for OpenClipboardGuard {
    fn drop(&mut self) {
        // SAFETY: this guard exists only after a successful OpenClipboard on the same thread.
        let _closed = unsafe { CloseClipboard() };
    }
}

struct OwnedGlobalMemory {
    handle: HGLOBAL,
    byte_length: usize,
}

impl OwnedGlobalMemory {
    fn from_bytes(bytes: &[u8]) -> Result<Self, ConditionalClipboardError> {
        let allocation = Self::allocate(bytes.len())?;
        allocation.copy_from(bytes.as_ptr(), bytes.len())?;
        Ok(allocation)
    }

    fn from_u16(values: &[u16]) -> Result<Self, ConditionalClipboardError> {
        let byte_length = values
            .len()
            .checked_mul(core::mem::size_of::<u16>())
            .ok_or_else(|| last_windows_error(ClipboardOperation::AllocateGlobalMemory))?;
        let allocation = Self::allocate(byte_length)?;
        allocation.copy_from(values.as_ptr().cast::<u8>(), byte_length)?;
        Ok(allocation)
    }

    fn allocate(byte_length: usize) -> Result<Self, ConditionalClipboardError> {
        // SAFETY: requested size is nonzero for every caller and GMEM_MOVEABLE is required by the
        // clipboard contract.
        let handle = unsafe { GlobalAlloc(GMEM_MOVEABLE, byte_length) };
        if handle.is_null() {
            Err(last_windows_error(ClipboardOperation::AllocateGlobalMemory))
        } else {
            Ok(Self {
                handle,
                byte_length,
            })
        }
    }

    fn copy_from(
        &self,
        source: *const u8,
        byte_length: usize,
    ) -> Result<(), ConditionalClipboardError> {
        // SAFETY: `self.handle` is a live movable allocation owned by this object.
        let destination = unsafe { GlobalLock(self.handle) }.cast::<u8>();
        if destination.is_null() {
            return Err(last_windows_error(ClipboardOperation::LockGlobalMemory));
        }
        // SAFETY: source and destination are valid for `byte_length`, do not overlap, and the
        // allocation was created at exactly this requested minimum size.
        unsafe { copy_nonoverlapping(source, destination, byte_length) };
        // SAFETY: balances the successful GlobalLock. Its zero return can mean the lock count
        // reached zero and is therefore not itself treated as failure.
        let _unlocked = unsafe { GlobalUnlock(self.handle) };
        Ok(())
    }

    const fn handle(&self) -> HANDLE {
        self.handle
    }

    fn release_to_clipboard(&mut self) {
        self.handle = null_mut();
    }
}

impl Drop for OwnedGlobalMemory {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: this allocation is still process-owned. Best-effort wiping limits plaintext
            // residue when clipboard publication fails before ownership transfers to Windows.
            let pointer = unsafe { GlobalLock(self.handle) }.cast::<u8>();
            if !pointer.is_null() {
                // SAFETY: the allocation was created for at least `byte_length` writable bytes.
                unsafe { write_bytes(pointer, 0, self.byte_length) };
                // SAFETY: balances the successful GlobalLock.
                let _unlocked = unsafe { GlobalUnlock(self.handle) };
            }
            // SAFETY: a non-null handle is still owned by this object and was never transferred.
            let _remaining = unsafe { GlobalFree(self.handle) };
        }
    }
}

unsafe fn clipboard_bytes(format: u32, expected_length: usize) -> Option<Vec<u8>> {
    // SAFETY: caller guarantees the clipboard is open.
    let handle = unsafe { GetClipboardData(format) };
    if handle.is_null() {
        return None;
    }
    // SAFETY: `handle` was obtained from GetClipboardData while the clipboard remains open.
    let size = unsafe { GlobalSize(handle) };
    if size < expected_length || size > MAX_CLIPBOARD_STORAGE_BYTES {
        return None;
    }
    // SAFETY: same live clipboard handle as above.
    let pointer = unsafe { GlobalLock(handle) }.cast::<u8>();
    if pointer.is_null() {
        return None;
    }
    // SAFETY: GlobalSize reported at least expected_length readable bytes.
    let value = unsafe { slice::from_raw_parts(pointer, expected_length) }.to_vec();
    // SAFETY: balances the successful GlobalLock.
    let _unlocked = unsafe { GlobalUnlock(handle) };
    Some(value)
}

unsafe fn clipboard_unicode_text() -> Option<Zeroizing<String>> {
    // SAFETY: caller guarantees the clipboard is open.
    let handle = unsafe { GetClipboardData(u32::from(CF_UNICODETEXT)) };
    if handle.is_null() {
        return None;
    }
    // SAFETY: `handle` was obtained from GetClipboardData while the clipboard remains open.
    let size = unsafe { GlobalSize(handle) };
    if size < core::mem::size_of::<u16>()
        || size > MAX_CLIPBOARD_STORAGE_BYTES
        || !size.is_multiple_of(core::mem::size_of::<u16>())
    {
        return None;
    }
    // SAFETY: same live clipboard handle as above.
    let pointer = unsafe { GlobalLock(handle) }.cast::<u16>();
    if pointer.is_null() {
        return None;
    }
    let code_unit_count = size / core::mem::size_of::<u16>();
    // SAFETY: GlobalSize bounds the readable allocation and pointer alignment comes from HGLOBAL.
    let code_units = unsafe { slice::from_raw_parts(pointer, code_unit_count) };
    let terminator = code_units.iter().position(|value| *value == 0);
    let text = terminator.and_then(|end| String::from_utf16(&code_units[..end]).ok());
    // SAFETY: balances the successful GlobalLock.
    let _unlocked = unsafe { GlobalUnlock(handle) };
    text.map(Zeroizing::new)
}

fn last_windows_error(operation: ClipboardOperation) -> ConditionalClipboardError {
    // SAFETY: GetLastError has no pointer or lifetime preconditions.
    let error_code = unsafe { GetLastError() };
    ConditionalClipboardError::WindowsApiFailure {
        operation,
        error_code,
    }
}

#[cfg(test)]
mod tests {
    use core::cell::Cell;
    use std::rc::Rc;
    use std::time::Duration;

    use mmp_domain::{CryptographicRandomError, CryptographicRandomSource};

    use super::{
        CONTENT_MAC_LENGTH, ClipboardBackend, ClipboardClock, ConditionalClipboardClearOutcome,
        ConditionalClipboardController, ConditionalClipboardError, MIN_CLEAR_TIMEOUT,
        MonotonicTime, OWNERSHIP_MARKER_LENGTH, SecretBytes, SecretKey,
        verify_clipboard_content_mac,
    };

    #[derive(Clone)]
    struct TestClock(Rc<Cell<u64>>);

    impl TestClock {
        fn new(milliseconds: u64) -> Self {
            Self(Rc::new(Cell::new(milliseconds)))
        }

        fn set(&self, milliseconds: u64) {
            self.0.set(milliseconds);
        }
    }

    impl ClipboardClock for TestClock {
        fn now(&self) -> MonotonicTime {
            MonotonicTime::from_millis(self.0.get())
        }
    }

    struct TestRandom(u8);

    impl CryptographicRandomSource for TestRandom {
        fn fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), CryptographicRandomError> {
            destination.fill(self.0);
            self.0 = self.0.wrapping_add(1);
            Ok(())
        }
    }

    #[derive(Default)]
    struct FakeClipboardBackend {
        sequence: u32,
        text: Vec<u8>,
        marker: [u8; OWNERSHIP_MARKER_LENGTH],
        clear_count: usize,
        busy_once: bool,
    }

    impl ClipboardBackend for FakeClipboardBackend {
        fn replace_text(
            &mut self,
            text: &str,
            ownership_marker: &[u8; OWNERSHIP_MARKER_LENGTH],
        ) -> Result<u32, ConditionalClipboardError> {
            self.sequence = self.sequence.wrapping_add(1);
            self.text = text.as_bytes().to_vec();
            self.marker = *ownership_marker;
            Ok(self.sequence)
        }

        fn clear_if_matches(
            &mut self,
            expected_sequence: u32,
            ownership_marker: &[u8; OWNERSHIP_MARKER_LENGTH],
            fingerprint_key: &SecretKey,
            expected_content_mac: &[u8; CONTENT_MAC_LENGTH],
        ) -> Result<bool, ConditionalClipboardError> {
            if self.busy_once {
                self.busy_once = false;
                return Err(ConditionalClipboardError::WindowsApiFailure {
                    operation: super::ClipboardOperation::Open,
                    error_code: 5,
                });
            }
            if self.sequence != expected_sequence || self.marker != *ownership_marker {
                return Ok(false);
            }
            if verify_clipboard_content_mac(fingerprint_key, &self.text, expected_content_mac)
                .is_err()
            {
                return Ok(false);
            }
            self.text.clear();
            self.marker.fill(0);
            self.sequence = self.sequence.wrapping_add(1);
            self.clear_count += 1;
            Ok(true)
        }
    }

    #[test]
    fn due_clear_requires_unchanged_sequence_marker_and_exact_content() {
        let clock = TestClock::new(1_000);
        let mut clipboard = ConditionalClipboardController::new(
            FakeClipboardBackend::default(),
            clock.clone(),
            TestRandom(0x31),
        );
        let secret = SecretBytes::from_utf8("public synthetic clipboard password".to_owned());
        let receipt = clipboard
            .write_secret(&secret, MIN_CLEAR_TIMEOUT)
            .unwrap_or_else(|error| panic!("synthetic clipboard write failed: {error:?}"));
        assert_eq!(receipt.clear_after(), Duration::from_secs(5));
        assert!(format!("{clipboard:?}").contains("[REDACTED]"));
        assert!(!format!("{clipboard:?}").contains("synthetic clipboard password"));
        assert_eq!(
            clipboard.clear_if_due(),
            Ok(ConditionalClipboardClearOutcome::NotDue)
        );

        clock.set(6_000);
        assert_eq!(
            clipboard.clear_if_due(),
            Ok(ConditionalClipboardClearOutcome::Cleared)
        );
        assert_eq!(clipboard.backend.clear_count, 1);
        assert!(!clipboard.has_pending_clear());

        clock.set(10_000);
        clipboard
            .write_secret(&secret, MIN_CLEAR_TIMEOUT)
            .unwrap_or_else(|error| panic!("second synthetic write failed: {error:?}"));
        clipboard.backend.text = b"other text with forged sequence and marker".to_vec();
        clock.set(15_000);
        assert_eq!(
            clipboard.clear_if_due(),
            Ok(ConditionalClipboardClearOutcome::ClipboardChanged)
        );
        assert_eq!(clipboard.backend.clear_count, 1);
        assert_eq!(
            clipboard.backend.text,
            b"other text with forged sequence and marker"
        );

        clock.set(20_000);
        clipboard
            .write_secret(&secret, MIN_CLEAR_TIMEOUT)
            .unwrap_or_else(|error| panic!("third synthetic write failed: {error:?}"));
        clipboard.backend.sequence = clipboard.backend.sequence.wrapping_add(1);
        clock.set(25_000);
        assert_eq!(
            clipboard.clear_if_due(),
            Ok(ConditionalClipboardClearOutcome::ClipboardChanged)
        );
        assert_eq!(clipboard.backend.clear_count, 1);
    }

    #[test]
    fn failed_forced_clear_stays_due_for_retry() {
        let clock = TestClock::new(50_000);
        let mut clipboard = ConditionalClipboardController::new(
            FakeClipboardBackend::default(),
            clock,
            TestRandom(0x41),
        );
        let secret = SecretBytes::from_utf8("public retry value".to_owned());
        clipboard
            .write_secret(&secret, MIN_CLEAR_TIMEOUT)
            .unwrap_or_else(|error| panic!("synthetic retry write failed: {error:?}"));
        clipboard.backend.busy_once = true;
        assert!(matches!(
            clipboard.clear_now_if_owned(),
            Err(ConditionalClipboardError::WindowsApiFailure { .. })
        ));
        assert!(clipboard.has_pending_clear());
        assert_eq!(
            clipboard.clear_if_due(),
            Ok(ConditionalClipboardClearOutcome::Cleared)
        );
        assert!(!clipboard.has_pending_clear());
    }

    #[test]
    fn invalid_text_or_timeout_never_reaches_clipboard() {
        let clock = TestClock::new(100);
        let mut clipboard = ConditionalClipboardController::new(
            FakeClipboardBackend::default(),
            clock,
            TestRandom(0x51),
        );
        assert_eq!(
            clipboard.write_secret(
                &SecretBytes::from_utf8("contains\0nul".to_owned()),
                MIN_CLEAR_TIMEOUT
            ),
            Err(ConditionalClipboardError::EmbeddedNull)
        );
        assert_eq!(
            clipboard.write_secret(&SecretBytes::new(vec![0xff]), MIN_CLEAR_TIMEOUT),
            Err(ConditionalClipboardError::InvalidUtf8)
        );
        assert_eq!(
            clipboard.write_secret(
                &SecretBytes::from_utf8("synthetic".to_owned()),
                Duration::from_secs(4)
            ),
            Err(ConditionalClipboardError::InvalidClearTimeout)
        );
        assert_eq!(clipboard.backend.sequence, 0);
        assert!(!clipboard.has_pending_clear());
    }
}
