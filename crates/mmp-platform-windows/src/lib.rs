//! Windows platform boundary for cryptographic IDs, atomic files, and security events.
//!
//! All Windows FFI and `unsafe` code is confined to this crate. Application and domain crates keep
//! `unsafe_code = "forbid"` and receive only typed IDs and [`mmp_domain::LockReason`] values.

#![allow(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]

mod atomic_file;
mod clipboard;
mod rng;
mod security_events;

pub use atomic_file::{
    AtomicFileError, AtomicWriteReport, VaultSaveLock, acquire_vault_save_lock,
    read_existing_container_for_update, replace_encrypted_container_atomically,
};
pub use clipboard::{
    ClipboardOperation, ClipboardWriteReceipt, ConditionalClipboardClearOutcome,
    ConditionalClipboardError, WindowsClipboardOwner, WindowsConditionalClipboard,
    validate_clipboard_clear_timeout,
};
pub use rng::{WindowsCngIdSource, WindowsCngRandomSource};
pub use security_events::{
    SecurityEventDrainReport, WindowsSecurityEventMonitor, WindowsSecurityEventMonitorError,
    dispatch_security_message, lock_reason_for_windows_message,
};
