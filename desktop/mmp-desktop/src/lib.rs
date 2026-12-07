//! Composition root for the CipherNest Windows desktop application.
//!
//! This crate deliberately has no UI yet. It connects the unique authenticated application service
//! to Windows cryptographic IDs and authority-lowering operating-system events, and composes vault
//! opening and persistence with the Windows atomic-file boundary. A desktop UI must use this
//! runtime instead of constructing a parallel unlock, lock, or persistence path.

#![forbid(unsafe_code)]

use std::fs;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

mod profiles;

pub use profiles::{
    DEFAULT_LOCAL_PROFILE_ID, LocalProfileCreationError, LocalProfileDiscoveryError,
    LocalVaultProfile, create_local_profile, discover_local_profiles,
};

pub use mmp_app::{
    AuthenticatedAuditEventSummary, AuthenticatedEntrySummary, AuthenticatedHistorySummary,
    AuthorizationPolicy, SecondaryPasswordChallenge, SecondaryPasswordChallengeError,
};
use mmp_app::{
    AuthenticatedVaultViewError, AuthorizedEntrySecret, EntryCreationCommitError,
    EntryCreationPreparationError, EntryDeletionCommitError, EntryDeletionPreparationError,
    EntryLeaseError, EntryModificationCommitError, EntryModificationPreparationError,
    EntrySecretAccessError, LeaseGrant, LockReport, PreparedEntryModificationV1,
    SettingsChangeCommitError, SettingsChangePreparationError, SystemMonotonicClock, UnlockReport,
    UnlockedVaultSummary, VaultApplicationService, VaultUnlockError,
};
pub use mmp_crypto::SecretBytes;
use mmp_crypto::{KdfParameters, secret_keys_match, sha256_digest};
pub use mmp_domain::{
    AllowedActions, AuthorizationAction, AuthorizationSource, EntryId, HistoryId, LeaseId,
    LeaseUse, LockReason,
};
use mmp_domain::{AuditEventId, CryptographicRandomSource, SessionStatus, VaultId};
use mmp_platform_windows::{
    AtomicFileError, AtomicWriteReport, ClipboardWriteReceipt, ConditionalClipboardClearOutcome,
    ConditionalClipboardError, SecurityEventDrainReport, WindowsCngIdSource,
    WindowsCngRandomSource, WindowsConditionalClipboard, WindowsSecurityEventMonitor,
    WindowsSecurityEventMonitorError, acquire_vault_save_lock, read_existing_container_for_update,
    replace_encrypted_container_atomically, validate_clipboard_clear_timeout,
};
pub use mmp_vault::{
    AuditChangedFieldsV1, AuditEventTypeV1, HistoryPruneSelectionV1, HistoryReasonV1,
    PasswordHistoryPolicyV1, ThemeModeV1, VaultSettingsV1,
};
use mmp_vault::{
    EntryMetadataV1, EntrySecretFormatError, EntrySecretV1, MAX_PICTURE_UNLOCK_IMAGE_LENGTH,
    MAX_TEXT_PASSWORD_LENGTH, NewEntryProtectionV1, OpenedStructuredVaultV1, PayloadFormatError,
    PictureUnlockCreationError, PictureUnlockOpenError, SettingsFormatError, StructuredVaultError,
    VaultMutationErrorV1, VaultPayloadV1, create_picture_unlock_v1, create_structured_vault_v1,
    inspect_picture_unlock_v1, open_picture_unlock_v1, open_structured_vault_v1,
    prepare_master_password_change_v1, prepare_restore_vault_from_recovery_v1,
};

type ProductionApplication = VaultApplicationService<SystemMonotonicClock, WindowsCngIdSource>;

/// Minimum number of Unicode scalar values accepted for a new text master password.
pub const MIN_MASTER_PASSWORD_CHARACTERS: usize = 12;
/// Maximum UTF-8 byte length accepted before an expensive password derivation.
pub const MAX_MASTER_PASSWORD_BYTES: usize = 1_024;
/// Smallest password accepted by the local generator.
pub const MIN_GENERATED_PASSWORD_LENGTH: usize = 8;
/// Largest password accepted by the local generator.
pub const MAX_GENERATED_PASSWORD_LENGTH: usize = 128;
/// Smallest user-selectable password validity period.
pub const MIN_ENTRY_VALIDITY_DAYS: u32 = 1;
/// Largest user-selectable password validity period (ten years).
pub const MAX_ENTRY_VALIDITY_DAYS: u32 = 3_650;
/// Largest UTF-8 credential file accepted for one encrypted entry.
pub const MAX_CREDENTIAL_FILE_LENGTH: usize = MAX_TEXT_PASSWORD_LENGTH;
/// Minimum number of image regions required by the optional picture-unlock gesture.
pub const MIN_PICTURE_GESTURE_POINTS: usize = 6;
/// Maximum number of image regions accepted by the optional picture-unlock gesture.
pub const MAX_PICTURE_GESTURE_POINTS: usize = 16;
/// Horizontal regions in the stable picture-unlock grid.
pub const PICTURE_GESTURE_GRID_COLUMNS: u8 = 16;
/// Vertical regions in the stable picture-unlock grid.
pub const PICTURE_GESTURE_GRID_ROWS: u8 = 12;

const GENERATED_PASSWORD_LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
const GENERATED_PASSWORD_DIGITS: &[u8] = b"0123456789";
const GENERATED_PASSWORD_SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{};:,.?";

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
const APPLICATION_DIRECTORY_NAME: &str = "CipherNest";
const DEFAULT_VAULT_FILE_NAME: &str = "vault.mmpv";
const PICTURE_UNLOCK_SIDECAR_SUFFIX: &str = ".picture-unlock";
const PICTURE_UNLOCK_IMAGE_PREFIX: &str = "unlock-image-";

/// Reason a picture-unlock click sequence cannot be used as KDF input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PictureGestureEncodingError {
    /// Fewer than the required number of regions were supplied.
    TooShort,
    /// More than the fixed resource ceiling of regions were supplied.
    TooLong,
    /// A coordinate was non-finite or outside the normalized half-open range `[0, 1)`.
    InvalidCoordinate,
}

/// Canonically encodes normalized picture clicks into zeroizing KDF input.
///
/// The UI must map clicks into the displayed image rather than the surrounding letterbox. The
/// returned secret is only input to the separately salted picture-unlock wrapper; it must never be
/// written to disk or used as the vault's master password.
pub fn encode_picture_gesture(
    points: &[(f32, f32)],
) -> Result<SecretBytes, PictureGestureEncodingError> {
    if points.len() < MIN_PICTURE_GESTURE_POINTS {
        return Err(PictureGestureEncodingError::TooShort);
    }
    if points.len() > MAX_PICTURE_GESTURE_POINTS {
        return Err(PictureGestureEncodingError::TooLong);
    }

    let mut encoded = Vec::with_capacity(32 + points.len() * 2);
    encoded.extend_from_slice(b"CipherNest picture gesture v1\0");
    encoded.push(PICTURE_GESTURE_GRID_COLUMNS);
    encoded.push(PICTURE_GESTURE_GRID_ROWS);
    encoded.push(points.len() as u8);
    for &(x, y) in points {
        if !x.is_finite() || !y.is_finite() || !(0.0..1.0).contains(&x) || !(0.0..1.0).contains(&y)
        {
            return Err(PictureGestureEncodingError::InvalidCoordinate);
        }
        encoded.push((x * f32::from(PICTURE_GESTURE_GRID_COLUMNS)).floor() as u8);
        encoded.push((y * f32::from(PICTURE_GESTURE_GRID_ROWS)).floor() as u8);
    }
    Ok(SecretBytes::new(encoded))
}

/// Failure while resolving and preparing the per-user default vault location.
#[derive(Debug)]
pub enum DefaultVaultPathError {
    /// Windows did not provide a usable per-user local application-data directory.
    LocalApplicationDataUnavailable,
    /// The Windows-provided path was unexpectedly not absolute.
    LocalApplicationDataNotAbsolute,
    /// The application directory could not be created.
    CreateApplicationDirectory(std::io::Error),
    /// The application directory could not be inspected.
    InspectApplicationDirectory(std::io::Error),
    /// The application-data child exists but is not a directory.
    ApplicationPathIsNotDirectory,
    /// The application directory is a junction, symbolic link, or another reparse point.
    ApplicationDirectoryIsReparsePoint,
}

/// Failure while configuring the optional picture-unlock convenience credential.
#[derive(Debug)]
pub enum DesktopPictureUnlockConfigurationError {
    /// A Windows authority-lowering event invalidated the request before persistence.
    InterruptedBeforeCommit(SecurityEventDrainReport),
    /// The application service is locked.
    VaultLocked,
    /// The requested target differs from the exact authenticated vault path.
    VaultPathMismatch,
    /// The encrypted vault changed since the current session authenticated it.
    CurrentRevisionChanged,
    /// The current vault could not be read under its cooperative save lock.
    VaultRead(AtomicFileError),
    /// The supplied current text recovery password did not authenticate the vault.
    CurrentPasswordAuthentication(StructuredVaultError),
    /// The image could not be read.
    ImageRead(std::io::Error),
    /// The image is a link, not a regular file, empty, or above the fixed size ceiling.
    UnsafeImageFile,
    /// Only locally decoded PNG and JPEG images are accepted by this version.
    UnsupportedImageFormat,
    /// The ordered click sequence failed canonical validation.
    InvalidGesture(PictureGestureEncodingError),
    /// The authenticated wrapper could not be constructed.
    Wrapper(PictureUnlockCreationError),
    /// A deterministic same-directory sidecar path could not be formed.
    InvalidSidecarPath,
    /// The content-addressed image could not be written atomically.
    ImageWrite(AtomicFileError),
    /// The encrypted picture-unlock wrapper could not be written atomically.
    SidecarWrite(AtomicFileError),
    /// Files committed, then a Windows security event forced the session to lock.
    CommittedThenInterrupted(SecurityEventDrainReport),
}

/// Failure while using an existing picture-unlock convenience credential.
#[derive(Debug)]
pub enum DesktopPictureUnlockError {
    /// The ordered click sequence failed canonical validation.
    InvalidGesture(PictureGestureEncodingError),
    /// A deterministic sidecar or image path could not be formed.
    InvalidSidecarPath,
    /// The sidecar could not be read.
    SidecarRead(AtomicFileError),
    /// The sidecar, image, or gesture did not authenticate.
    Authentication(PictureUnlockOpenError),
    /// The bound local image could not be read safely.
    ImageRead(std::io::Error),
    /// The bound image is missing, linked, empty, oversized, or unsupported.
    UnsafeImageFile,
    /// The recovered text credential could not unlock the exact bound vault.
    Vault(DesktopUnlockError),
}

/// Non-secret result of one committed picture-unlock configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DesktopPictureUnlockConfigurationReport {
    image_path: PathBuf,
    sidecar_path: PathBuf,
}

impl DesktopPictureUnlockConfigurationReport {
    /// Content-addressed local image path used by the lock screen.
    #[must_use]
    pub fn image_path(&self) -> &Path {
        &self.image_path
    }

    /// Encrypted versioned wrapper path associated with the selected vault.
    #[must_use]
    pub fn sidecar_path(&self) -> &Path {
        &self.sidecar_path
    }
}

/// Failure while creating the initial encrypted vault.
#[derive(Debug)]
pub enum DesktopVaultCreationError {
    /// The text master password does not meet the minimum character count.
    MasterPasswordTooShort,
    /// The UTF-8 master password exceeds the fixed resource ceiling.
    MasterPasswordTooLong,
    /// The supplied password bytes were not valid UTF-8.
    MasterPasswordIsNotUtf8,
    /// The canonical empty payload could not be constructed.
    Payload(PayloadFormatError),
    /// Encryption, key derivation, or cryptographic randomness failed.
    Structured(StructuredVaultError),
    /// The encrypted file could not be written through the create-only atomic boundary.
    Platform(AtomicFileError),
}

/// Failure while requesting authenticated entry metadata from the desktop runtime.
#[derive(Debug)]
pub enum DesktopVaultViewError {
    /// A Windows authority-lowering event or lost monitor invalidated and cleared the result.
    InterruptedBySecurityEvent(SecurityEventDrainReport),
    /// The application service is locked.
    Application(AuthenticatedVaultViewError),
}

/// Failure while obtaining a protected-entry verification prompt through the desktop boundary.
#[derive(Debug)]
pub enum DesktopSecondaryChallengeError {
    /// A Windows authority-lowering event or lost monitor invalidated and cleared the result.
    InterruptedBySecurityEvent(SecurityEventDrainReport),
    /// The application service is locked, the entry is missing, or it is not protected.
    Application(SecondaryPasswordChallengeError),
}

/// Optional second layer for a newly created password entry.
pub struct DesktopSecondaryProtection {
    password: SecretBytes,
    hint: String,
}

impl DesktopSecondaryProtection {
    /// Takes ownership of the secondary password and its optional user-visible hint.
    #[must_use]
    pub fn new(password: SecretBytes, hint: String) -> Self {
        Self { password, hint }
    }
}

impl core::fmt::Debug for DesktopSecondaryProtection {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("DesktopSecondaryProtection")
            .field("password", &"[REDACTED]")
            .field("hint", &"[REDACTED]")
            .finish()
    }
}

/// Owned new-entry request crossing from the UI adapter into the desktop security runtime.
pub struct DesktopNewEntry {
    name: String,
    username: String,
    password: SecretBytes,
    secondary: Option<DesktopSecondaryProtection>,
    validity_days: Option<u32>,
    credential_file_name: Option<String>,
}

enum DesktopExpiryUpdate {
    Keep,
    Permanent,
    ValidForDays(u32),
}

/// Owned entry-modification request crossing from the UI into the desktop security runtime.
pub struct DesktopEntryUpdate {
    entry_id: EntryId,
    name: String,
    username: String,
    replacement_password: Option<SecretBytes>,
    secondary_password: Option<SecretBytes>,
    expiry_update: DesktopExpiryUpdate,
    credential_file_name_update: Option<Option<String>>,
}

/// User settings selected by the authenticated desktop UI.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DesktopSettingsUpdate {
    theme: ThemeModeV1,
    accent_rgb: [u8; 3],
    auto_lock_seconds: u32,
    floating_ball_enabled: bool,
    motion_effects_enabled: bool,
    history_enabled: bool,
}

/// Rules for one local password-generation request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DesktopPasswordGenerationOptions {
    length: usize,
    include_digits: bool,
    include_symbols: bool,
    first_character_letter: bool,
}

impl DesktopPasswordGenerationOptions {
    /// Creates generator rules; length validation occurs when generation is requested.
    #[must_use]
    pub const fn new(
        length: usize,
        include_digits: bool,
        include_symbols: bool,
        first_character_letter: bool,
    ) -> Self {
        Self {
            length,
            include_digits,
            include_symbols,
            first_character_letter,
        }
    }
}

impl DesktopSettingsUpdate {
    /// Creates an update; the clipboard timeout not represented by the UI is preserved.
    #[must_use]
    pub const fn new(
        theme: ThemeModeV1,
        accent_rgb: [u8; 3],
        auto_lock_seconds: u32,
        floating_ball_enabled: bool,
        motion_effects_enabled: bool,
        history_enabled: bool,
    ) -> Self {
        Self {
            theme,
            accent_rgb,
            auto_lock_seconds,
            floating_ball_enabled,
            motion_effects_enabled,
            history_enabled,
        }
    }
}

impl DesktopEntryUpdate {
    /// Creates an update; authoritative protection and metadata validation occur inside the app.
    #[must_use]
    pub fn new(
        entry_id: EntryId,
        name: String,
        username: String,
        replacement_password: Option<SecretBytes>,
        secondary_password: Option<SecretBytes>,
    ) -> Self {
        let credential_file_name_update = replacement_password.as_ref().map(|_| None);
        Self {
            entry_id,
            name,
            username,
            replacement_password,
            secondary_password,
            expiry_update: DesktopExpiryUpdate::Keep,
            credential_file_name_update,
        }
    }

    /// Replaces the existing deadline; `None` makes the entry permanently valid.
    #[must_use]
    pub fn with_validity_days(mut self, validity_days: Option<u32>) -> Self {
        self.expiry_update = validity_days.map_or(
            DesktopExpiryUpdate::Permanent,
            DesktopExpiryUpdate::ValidForDays,
        );
        self
    }

    /// Marks the replacement password as content imported from this local file name.
    #[must_use]
    pub fn with_credential_file_name(mut self, file_name: String) -> Self {
        self.credential_file_name_update = Some(Some(file_name));
        self
    }
}

impl core::fmt::Debug for DesktopEntryUpdate {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("DesktopEntryUpdate")
            .field("entry_id", &"[REDACTED]")
            .field("metadata", &"[REDACTED]")
            .field(
                "replacement_password",
                &self.replacement_password.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "credential_file_name_update",
                &self
                    .credential_file_name_update
                    .as_ref()
                    .map(|_| "[REDACTED]"),
            )
            .field(
                "secondary_password",
                &self.secondary_password.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl DesktopNewEntry {
    /// Creates a request. Bounded field validation occurs inside the authenticated transaction.
    #[must_use]
    pub fn new(
        name: String,
        username: String,
        password: SecretBytes,
        secondary: Option<DesktopSecondaryProtection>,
    ) -> Self {
        Self {
            name,
            username,
            password,
            secondary,
            validity_days: None,
            credential_file_name: None,
        }
    }

    /// Adds an optional validity reminder period; `None` remains permanently valid.
    #[must_use]
    pub fn with_validity_days(mut self, validity_days: Option<u32>) -> Self {
        self.validity_days = validity_days;
        self
    }

    /// Marks the encrypted password bytes as imported UTF-8 credential-file content.
    #[must_use]
    pub fn with_credential_file_name(mut self, file_name: String) -> Self {
        self.credential_file_name = Some(file_name);
        self
    }
}

impl core::fmt::Debug for DesktopNewEntry {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("DesktopNewEntry")
            .field("metadata", &"[REDACTED]")
            .field("password", &"[REDACTED]")
            .field(
                "credential_file_name",
                &self.credential_file_name.as_ref().map(|_| "[REDACTED]"),
            )
            .field("secondary", &self.secondary.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Failure while creating, atomically persisting, and installing one entry revision.
#[derive(Debug)]
pub enum DesktopEntryCreationError {
    /// A Windows authority-lowering event invalidated the request before persistence.
    InterruptedBeforeCommit(SecurityEventDrainReport),
    /// The revision committed, then a Windows event forced the runtime back to locked state.
    CommittedThenInterrupted(SecurityEventDrainReport),
    /// No authenticated container is retained for this unlocked session.
    VaultLocked,
    /// The save target differs from the exact path authenticated at unlock.
    VaultPathMismatch,
    /// The system clock could not provide a supported positive Unix timestamp.
    InvalidSystemTime,
    /// The requested validity period is outside 1–3650 days or overflows the clock.
    InvalidValidityDays,
    /// Windows CNG did not provide two fresh nonzero identifiers.
    IdentifierGenerationFailed,
    /// User-visible metadata exceeded a fixed v1 limit or omitted the required name.
    Metadata(PayloadFormatError),
    /// The password was empty, invalid text, or exceeded the fixed secret limit.
    Secret(EntrySecretFormatError),
    /// The authenticated application service could not produce the mutation.
    Preparation(EntryCreationPreparationError),
    /// The target changed or the recovery/target atomic write failed.
    Persistence(VaultSaveTransactionError),
    /// The persisted candidate could not be installed into the same live root context.
    Commit(EntryCreationCommitError),
}

/// Failure while modifying, persisting, and installing one entry revision.
#[derive(Debug)]
pub enum DesktopEntryModificationError {
    /// A Windows authority-lowering event invalidated the request before persistence.
    InterruptedBeforeCommit(SecurityEventDrainReport),
    /// The revision committed, then a Windows event forced the runtime back to locked state.
    CommittedThenInterrupted(SecurityEventDrainReport),
    /// No authenticated container is retained for this unlocked session.
    VaultLocked,
    /// The save target differs from the exact path authenticated at unlock.
    VaultPathMismatch,
    /// The system clock could not provide a supported positive Unix timestamp.
    InvalidSystemTime,
    /// The requested validity period is outside 1–3650 days or overflows the clock.
    InvalidValidityDays,
    /// Windows CNG did not provide fresh nonzero transaction identifiers.
    IdentifierGenerationFailed,
    /// The replacement password was empty, invalid text, or exceeded the fixed limit.
    Secret(EntrySecretFormatError),
    /// The authenticated application service rejected the edit or credential.
    Preparation(EntryModificationPreparationError),
    /// The target changed or the recovery/target atomic write failed.
    Persistence(VaultSaveTransactionError),
    /// The persisted candidate could not be installed into the same live root context.
    Commit(EntryModificationCommitError),
}

/// Failure while deleting, persisting, and installing one entry revision.
#[derive(Debug)]
pub enum DesktopEntryDeletionError {
    /// A Windows authority-lowering event invalidated the request before persistence.
    InterruptedBeforeCommit(SecurityEventDrainReport),
    /// The revision committed, then a Windows event forced the runtime back to locked state.
    CommittedThenInterrupted(SecurityEventDrainReport),
    /// No authenticated container is retained for this unlocked session.
    VaultLocked,
    /// The save target differs from the exact path authenticated at unlock.
    VaultPathMismatch,
    /// The system clock could not provide a supported positive Unix timestamp.
    InvalidSystemTime,
    /// Windows CNG did not provide a fresh nonzero audit identifier.
    IdentifierGenerationFailed,
    /// The authenticated application service rejected the confirmation or credential.
    Preparation(EntryDeletionPreparationError),
    /// The target changed or the recovery/target atomic write failed.
    Persistence(VaultSaveTransactionError),
    /// The persisted candidate could not be installed into the same live root context.
    Commit(EntryDeletionCommitError),
}

/// Failure while changing and atomically persisting authenticated vault settings.
#[derive(Debug)]
pub enum DesktopSettingsChangeError {
    /// A Windows authority-lowering event invalidated the request before persistence.
    InterruptedBeforeCommit(SecurityEventDrainReport),
    /// The revision committed, then a Windows event forced the runtime back to locked state.
    CommittedThenInterrupted(SecurityEventDrainReport),
    /// No authenticated container is retained for this unlocked session.
    VaultLocked,
    /// The save target differs from the exact path authenticated at unlock.
    VaultPathMismatch,
    /// The system clock could not provide a supported positive Unix timestamp.
    InvalidSystemTime,
    /// A monotonic automatic-lock deadline could not be represented.
    InactivityDeadlineUnavailable,
    /// Windows CNG did not provide a fresh nonzero audit identifier.
    IdentifierGenerationFailed,
    /// The assembled settings did not satisfy fixed format bounds.
    Settings(SettingsFormatError),
    /// The authenticated application service could not produce the mutation.
    Preparation(SettingsChangePreparationError),
    /// The target changed or the recovery/target atomic write failed.
    Persistence(VaultSaveTransactionError),
    /// The persisted candidate could not be installed into the same live root context.
    Commit(SettingsChangeCommitError),
}

/// Failure while changing the master password and atomically persisting the next revision.
#[derive(Debug)]
pub enum DesktopMasterPasswordChangeError {
    /// A Windows authority-lowering event invalidated the request before persistence.
    InterruptedBeforeCommit(SecurityEventDrainReport),
    /// No authenticated container is retained for this unlocked session.
    VaultLocked,
    /// The save target differs from the exact path authenticated at unlock.
    VaultPathMismatch,
    /// The new password does not meet the minimum character count.
    NewPasswordTooShort,
    /// The new password exceeds the fixed UTF-8 byte ceiling.
    NewPasswordTooLong,
    /// The new password is not valid UTF-8.
    NewPasswordIsNotUtf8,
    /// The new password is byte-for-byte identical to the current password.
    PasswordUnchanged,
    /// The system clock could not provide a supported positive Unix timestamp.
    InvalidSystemTime,
    /// Windows CNG did not provide a fresh nonzero audit identifier.
    IdentifierGenerationFailed,
    /// Current-password authentication or candidate construction failed.
    Candidate(StructuredVaultError),
    /// The candidate did not advance exactly one revision.
    CandidateInvariantFailed,
    /// The target changed or the recovery/target atomic write failed.
    Persistence(VaultSaveTransactionError),
}

/// Non-secret result of one fully committed entry creation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DesktopEntryCreationReport {
    summary: UnlockedVaultSummary,
}

/// Non-secret result of one fully committed entry modification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DesktopEntryModificationReport {
    summary: UnlockedVaultSummary,
}

/// Non-secret result of one fully committed entry deletion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DesktopEntryDeletionReport {
    summary: UnlockedVaultSummary,
}

/// Non-secret result of one fully committed settings revision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DesktopSettingsChangeReport {
    summary: UnlockedVaultSummary,
}

/// Non-secret result of one committed master-password change.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DesktopMasterPasswordChangeReport {
    recovery_revision: u64,
    committed_revision: u64,
}

impl DesktopSettingsChangeReport {
    /// Authenticated post-commit vault summary.
    #[must_use]
    pub const fn summary(self) -> UnlockedVaultSummary {
        self.summary
    }
}

impl DesktopMasterPasswordChangeReport {
    /// Revision retained in `.recovery` under the previous master password.
    #[must_use]
    pub const fn recovery_revision(self) -> u64 {
        self.recovery_revision
    }

    /// New current revision protected by the new master password.
    #[must_use]
    pub const fn committed_revision(self) -> u64 {
        self.committed_revision
    }
}

impl DesktopEntryDeletionReport {
    /// Authenticated post-commit vault summary.
    #[must_use]
    pub const fn summary(self) -> UnlockedVaultSummary {
        self.summary
    }
}

impl DesktopEntryModificationReport {
    /// Authenticated post-commit vault summary.
    #[must_use]
    pub const fn summary(self) -> UnlockedVaultSummary {
        self.summary
    }
}

impl DesktopEntryCreationReport {
    /// Authenticated post-commit vault summary.
    #[must_use]
    pub const fn summary(self) -> UnlockedVaultSummary {
        self.summary
    }
}

/// Resolves and prepares `%LOCALAPPDATA%/CipherNest/vault.mmpv`.
///
/// The exact application child is created if absent. An existing link or reparse point is rejected
/// so the default location cannot silently redirect the vault outside the selected local boundary.
pub fn prepare_default_vault_path() -> Result<PathBuf, DefaultVaultPathError> {
    let local_application_data = std::env::var_os("LOCALAPPDATA")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .ok_or(DefaultVaultPathError::LocalApplicationDataUnavailable)?;
    if !local_application_data.is_absolute() {
        return Err(DefaultVaultPathError::LocalApplicationDataNotAbsolute);
    }
    let application_directory = local_application_data.join(APPLICATION_DIRECTORY_NAME);
    match fs::create_dir(&application_directory) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(DefaultVaultPathError::CreateApplicationDirectory(error)),
    }
    let metadata = fs::symlink_metadata(&application_directory)
        .map_err(DefaultVaultPathError::InspectApplicationDirectory)?;
    if !metadata.is_dir() {
        return Err(DefaultVaultPathError::ApplicationPathIsNotDirectory);
    }
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(DefaultVaultPathError::ApplicationDirectoryIsReparsePoint);
    }
    Ok(application_directory.join(DEFAULT_VAULT_FILE_NAME))
}

/// Creates and atomically persists a new empty vault using the production KDF and Windows CNG.
///
/// This is a create-only operation: it never overwrites an existing target.
pub fn create_new_vault_v1_at_path(
    target: &Path,
    master_password: &SecretBytes,
) -> Result<AtomicWriteReport, DesktopVaultCreationError> {
    create_new_vault_v1_at_path_with(
        target,
        master_password,
        KdfParameters::default(),
        &mut WindowsCngRandomSource,
    )
}

#[derive(Clone, Copy)]
enum MasterPasswordValidationError {
    TooShort,
    TooLong,
    NotUtf8,
}

fn validate_master_password(
    master_password: &SecretBytes,
) -> Result<(), MasterPasswordValidationError> {
    let password_bytes = master_password.expose_secret();
    if password_bytes.len() > MAX_MASTER_PASSWORD_BYTES {
        return Err(MasterPasswordValidationError::TooLong);
    }
    let password_text =
        core::str::from_utf8(password_bytes).map_err(|_| MasterPasswordValidationError::NotUtf8)?;
    if password_text.chars().count() < MIN_MASTER_PASSWORD_CHARACTERS {
        return Err(MasterPasswordValidationError::TooShort);
    }
    Ok(())
}

fn create_new_vault_v1_at_path_with<R>(
    target: &Path,
    master_password: &SecretBytes,
    kdf_parameters: KdfParameters,
    random: &mut R,
) -> Result<AtomicWriteReport, DesktopVaultCreationError>
where
    R: CryptographicRandomSource,
{
    if let Err(error) = validate_master_password(master_password) {
        return Err(match error {
            MasterPasswordValidationError::TooShort => {
                DesktopVaultCreationError::MasterPasswordTooShort
            }
            MasterPasswordValidationError::TooLong => {
                DesktopVaultCreationError::MasterPasswordTooLong
            }
            MasterPasswordValidationError::NotUtf8 => {
                DesktopVaultCreationError::MasterPasswordIsNotUtf8
            }
        });
    }
    let payload = VaultPayloadV1::new(Vec::new()).map_err(DesktopVaultCreationError::Payload)?;
    let encrypted_container =
        create_structured_vault_v1(master_password, &payload, kdf_parameters, random)
            .map_err(DesktopVaultCreationError::Structured)?;
    persist_new_vault_v1_atomically(target, &encrypted_container, master_password)
        .map_err(DesktopVaultCreationError::Platform)
}

/// Failure while opening a vault through the formal desktop security boundary.
#[derive(Debug)]
pub enum DesktopUnlockError {
    /// A queued/new Windows authority-lowering event or a permanently lost monitor invalidated it.
    InterruptedBySecurityEvent(SecurityEventDrainReport),
    /// The encrypted file could not be safely locked or read.
    Platform(AtomicFileError),
    /// Authenticated opening or application-session creation failed.
    Application(VaultUnlockError),
    /// A monotonic automatic-lock deadline could not be represented.
    InactivityDeadlineUnavailable,
}

/// Failure while issuing a standard or secondary-authenticated entry lease through the desktop.
#[derive(Debug)]
pub enum DesktopEntryLeaseError {
    /// A Windows authority-lowering event or lost monitor invalidated the request.
    InterruptedBySecurityEvent(SecurityEventDrainReport),
    /// Authenticated metadata lookup, secondary verification, or lease creation failed.
    Application(EntryLeaseError),
}

/// Failure while opening an entry secret through a desktop authorization command.
#[derive(Debug)]
pub enum DesktopEntrySecretError {
    /// A Windows authority-lowering event or lost monitor invalidated and cleared the result.
    InterruptedBySecurityEvent(SecurityEventDrainReport),
    /// The application service rejected the lease or could not authenticate the entry ciphertext.
    Application(EntrySecretAccessError),
}

/// Failure while re-authenticating and revealing one historical password.
#[derive(Debug)]
pub enum DesktopHistoryRevealError {
    /// A Windows authority-lowering event invalidated and cleared the result.
    InterruptedBySecurityEvent(SecurityEventDrainReport),
    /// No authenticated container is retained for this unlocked session.
    VaultLocked,
    /// The supplied master password did not authenticate the current encrypted container.
    MasterAuthentication(StructuredVaultError),
    /// Standard or secondary entry authorization failed.
    Lease(EntryLeaseError),
    /// The lease or selected history ciphertext could not be opened.
    Secret(EntrySecretAccessError),
}

/// Failure while authorizing, decrypting, and conditionally copying an entry password.
#[derive(Debug)]
pub enum DesktopClipboardError {
    /// A Windows authority-lowering event or lost monitor invalidated and cleared the result.
    InterruptedBySecurityEvent(SecurityEventDrainReport),
    /// The application service rejected the copy lease or authenticated ciphertext.
    Application(EntrySecretAccessError),
    /// The Windows clipboard was busy, malformed, or rejected the bounded clear policy.
    Platform(ConditionalClipboardError),
}

/// Failure while generating a password inside the authenticated desktop runtime.
#[derive(Debug)]
pub enum DesktopPasswordGenerationError {
    /// A Windows authority-lowering event or lost monitor invalidated and cleared the result.
    InterruptedBySecurityEvent(SecurityEventDrainReport),
    /// Password generation is available only while the vault is unlocked.
    VaultLocked,
    /// The requested length is outside the supported 8–128 character range.
    InvalidLength,
    /// Windows CNG did not provide cryptographic randomness.
    RandomSourceUnavailable,
}

fn generate_password_with_random<R: CryptographicRandomSource>(
    options: DesktopPasswordGenerationOptions,
    random: &mut R,
) -> Result<SecretBytes, DesktopPasswordGenerationError> {
    if !(MIN_GENERATED_PASSWORD_LENGTH..=MAX_GENERATED_PASSWORD_LENGTH).contains(&options.length) {
        return Err(DesktopPasswordGenerationError::InvalidLength);
    }

    let mut alphabet = GENERATED_PASSWORD_LETTERS.to_vec();
    if options.include_digits {
        alphabet.extend_from_slice(GENERATED_PASSWORD_DIGITS);
    }
    if options.include_symbols {
        alphabet.extend_from_slice(GENERATED_PASSWORD_SYMBOLS);
    }

    let mut password = Vec::with_capacity(options.length);
    if options.first_character_letter {
        password.push(sample_character(GENERATED_PASSWORD_LETTERS, random)?);
    }
    password.push(sample_character(GENERATED_PASSWORD_LETTERS, random)?);
    if options.include_digits {
        password.push(sample_character(GENERATED_PASSWORD_DIGITS, random)?);
    }
    if options.include_symbols {
        password.push(sample_character(GENERATED_PASSWORD_SYMBOLS, random)?);
    }
    while password.len() < options.length {
        password.push(sample_character(&alphabet, random)?);
    }

    let shuffle_start = usize::from(options.first_character_letter);
    for index in ((shuffle_start + 1)..password.len()).rev() {
        let selected = shuffle_start + random_index(index + 1 - shuffle_start, random)?;
        password.swap(index, selected);
    }
    Ok(SecretBytes::new(password))
}

fn sample_character<R: CryptographicRandomSource>(
    alphabet: &[u8],
    random: &mut R,
) -> Result<u8, DesktopPasswordGenerationError> {
    random_index(alphabet.len(), random).map(|index| alphabet[index])
}

fn random_index<R: CryptographicRandomSource>(
    upper_bound: usize,
    random: &mut R,
) -> Result<usize, DesktopPasswordGenerationError> {
    debug_assert!((1..=u8::MAX as usize).contains(&upper_bound));
    let acceptance_limit = 256 - (256 % upper_bound);
    loop {
        let mut byte = [0_u8; 1];
        random
            .fill_bytes(&mut byte)
            .map_err(|_| DesktopPasswordGenerationError::RandomSourceUnavailable)?;
        let value = usize::from(byte[0]);
        if value < acceptance_limit {
            return Ok(value % upper_bound);
        }
    }
}

/// Creates a new complete v1 encrypted container without exposing keys or plaintext to the
/// platform adapter.
///
/// The container is cryptographically authenticated both before writing and after the temporary
/// file is read back. An existing target is never overwritten through this bootstrap path; all
/// updates must use [`persist_next_vault_revision_with_recovery`].
pub fn persist_new_vault_v1_atomically(
    target: &Path,
    encrypted_container: &[u8],
    master_password: &SecretBytes,
) -> Result<AtomicWriteReport, AtomicFileError> {
    let _save_lock = acquire_vault_save_lock(target)?;
    if open_structured_vault_v1(encrypted_container, master_password).is_err() {
        return Err(AtomicFileError::InputAuthenticationFailed);
    }
    match read_existing_container_for_update(target) {
        Ok(_) => return Err(AtomicFileError::TargetAlreadyExists),
        Err(AtomicFileError::TargetNotFound) => {}
        Err(error) => return Err(error),
    }
    replace_encrypted_container_atomically(target, encrypted_container, |candidate| {
        candidate == encrypted_container
    })
}

/// Authenticated vault identity and revision observed by a caller before editing.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ExpectedVaultRevision {
    vault_id: VaultId,
    revision: u64,
}

impl ExpectedVaultRevision {
    /// Captures conflict-check state only from a fully opened structured vault.
    #[must_use]
    pub fn from_opened(opened: &OpenedStructuredVaultV1) -> Self {
        Self {
            vault_id: opened.opened_vault().vault_id(),
            revision: opened.opened_vault().revision(),
        }
    }

    /// Expected current revision.
    #[must_use]
    pub const fn revision(self) -> u64 {
        self.revision
    }
}

impl core::fmt::Debug for ExpectedVaultRevision {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("ExpectedVaultRevision")
            .field("vault_id", &"[REDACTED]")
            .field("revision", &self.revision)
            .finish()
    }
}

/// Failure from an authenticated next-revision save transaction.
#[derive(Debug)]
pub enum VaultSaveTransactionError {
    /// Path validation, exclusive-lock acquisition, or current-file reading failed.
    Platform(AtomicFileError),
    /// The current target could not be opened as the expected structured vault.
    CurrentAuthentication(StructuredVaultError),
    /// The candidate could not be opened as a structured vault.
    CandidateAuthentication(StructuredVaultError),
    /// The target changed since the caller began editing.
    RevisionConflict,
    /// The candidate belongs to another vault.
    VaultIdentityMismatch,
    /// The candidate is not exactly one revision newer than the current target.
    CandidateRevisionMismatch,
    /// The current revision cannot be incremented.
    RevisionOverflow,
    /// The previous authenticated target could not be atomically stored as recovery data.
    RecoveryWrite(AtomicFileError),
    /// The candidate could not atomically replace the current target.
    TargetWrite(AtomicFileError),
    /// A same-directory recovery file name could not be constructed.
    InvalidRecoveryPath,
    /// A test hook interrupted the transaction after recovery but before target replacement.
    FaultInjected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum VaultSaveStage {
    RecoveryCommitted,
}

/// Result of committing exactly one new revision while retaining the previous authenticated file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VaultSaveTransactionReport {
    /// Revision copied to the recovery file.
    pub recovery_revision: u64,
    /// Revision installed as the current vault.
    pub committed_revision: u64,
}

/// Relationship between the selected recovery revision and the current revision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryRevisionRelation {
    /// The selected recovery is older than the current vault, which is the normal save state.
    Older,
    /// Both authenticated containers declare the same revision.
    Same,
    /// The selected recovery is newer, commonly after an earlier explicit restore.
    Newer,
}

/// Failure while loading and authenticating a current/recovery pair for user inspection.
#[derive(Debug)]
pub enum RecoveryInspectionError {
    /// The current encrypted file could not be read safely.
    CurrentRead(AtomicFileError),
    /// The recovery encrypted file could not be read safely.
    RecoveryRead(AtomicFileError),
    /// The current container did not pass complete structured authentication.
    CurrentAuthentication(StructuredVaultError),
    /// The recovery container did not pass complete structured authentication.
    RecoveryAuthentication(StructuredVaultError),
    /// Current and recovery identify different vaults.
    VaultIdentityMismatch,
    /// Current and recovery do not share the same root key.
    RootKeyMismatch,
    /// The root-key comparison primitive failed.
    CryptographicFailure,
    /// A same-directory recovery path could not be derived.
    InvalidRecoveryPath,
}

/// Authenticated, immutable recovery choice that is safe to display before confirmation.
///
/// The exact encrypted bytes are retained privately so a later confirmation restores precisely
/// the version the user inspected, even if the sidecar changes afterward. The current target is
/// still rechecked by revision immediately before persistence.
pub struct AuthenticatedRecoveryInspectionV1 {
    target: PathBuf,
    current_container: Vec<u8>,
    recovery_container: Vec<u8>,
    expected_current: ExpectedVaultRevision,
    current_revision: u64,
    recovery_revision: u64,
    current_entry_count: usize,
    recovery_entry_count: usize,
    current_modified: Option<SystemTime>,
    recovery_modified: Option<SystemTime>,
}

impl AuthenticatedRecoveryInspectionV1 {
    /// Authenticated revision currently installed at the target.
    #[must_use]
    pub const fn current_revision(&self) -> u64 {
        self.current_revision
    }

    /// Authenticated revision selected from the recovery sidecar.
    #[must_use]
    pub const fn recovery_revision(&self) -> u64 {
        self.recovery_revision
    }

    /// Relative ordering of the two authenticated revisions.
    #[must_use]
    pub const fn revision_relation(&self) -> RecoveryRevisionRelation {
        if self.recovery_revision < self.current_revision {
            RecoveryRevisionRelation::Older
        } else if self.recovery_revision == self.current_revision {
            RecoveryRevisionRelation::Same
        } else {
            RecoveryRevisionRelation::Newer
        }
    }

    /// Number of encrypted entries in the current authenticated payload.
    #[must_use]
    pub const fn current_entry_count(&self) -> usize {
        self.current_entry_count
    }

    /// Number of encrypted entries in the selected recovery payload.
    #[must_use]
    pub const fn recovery_entry_count(&self) -> usize {
        self.recovery_entry_count
    }

    /// Best-effort filesystem modification time for display only.
    #[must_use]
    pub const fn current_modified(&self) -> Option<SystemTime> {
        self.current_modified
    }

    /// Best-effort filesystem modification time for display only.
    #[must_use]
    pub const fn recovery_modified(&self) -> Option<SystemTime> {
        self.recovery_modified
    }

    /// Consumes the inspected version after the UI receives explicit user confirmation.
    #[must_use]
    pub fn confirm(self) -> ConfirmedRecoveryRestoreV1 {
        ConfirmedRecoveryRestoreV1 { inspection: self }
    }
}

impl core::fmt::Debug for AuthenticatedRecoveryInspectionV1 {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("AuthenticatedRecoveryInspectionV1")
            .field("target", &"[REDACTED]")
            .field("containers", &"[REDACTED]")
            .field("current_revision", &self.current_revision)
            .field("recovery_revision", &self.recovery_revision)
            .field("current_entry_count", &self.current_entry_count)
            .field("recovery_entry_count", &self.recovery_entry_count)
            .field("current_modified", &self.current_modified)
            .field("recovery_modified", &self.recovery_modified)
            .finish()
    }
}

/// Consumed authority proving that an authenticated recovery inspection was explicitly accepted.
pub struct ConfirmedRecoveryRestoreV1 {
    inspection: AuthenticatedRecoveryInspectionV1,
}

impl core::fmt::Debug for ConfirmedRecoveryRestoreV1 {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("ConfirmedRecoveryRestoreV1([REDACTED])")
    }
}

/// Failure while turning a confirmed recovery choice into a new persisted revision.
#[derive(Debug)]
pub enum RecoveryRestoreErrorV1 {
    /// The retained current/recovery pair could not produce an authenticated candidate.
    Candidate(VaultMutationErrorV1),
    /// The current target changed or the atomic save transaction failed.
    Persistence(VaultSaveTransactionError),
}

/// Failure while inspecting recovery through the live desktop security boundary.
#[derive(Debug)]
pub enum DesktopRecoveryInspectionError {
    /// A Windows authority-lowering event invalidated the request.
    InterruptedBySecurityEvent(SecurityEventDrainReport),
    /// No authenticated vault context is active.
    VaultLocked,
    /// The inspected target differs from the exact path authenticated at unlock.
    VaultPathMismatch,
    /// The file no longer matches the exact encrypted revision retained by the unlocked session.
    CurrentRevisionChanged,
    /// Current/recovery reading, authentication, or identity comparison failed.
    Inspection(RecoveryInspectionError),
}

/// Failure while restoring recovery through the live desktop security boundary.
#[derive(Debug)]
pub enum DesktopRecoveryRestoreError {
    /// A Windows authority-lowering event invalidated the request before persistence.
    InterruptedBeforeCommit(SecurityEventDrainReport),
    /// No authenticated vault context is active.
    VaultLocked,
    /// The inspected target differs from the exact path authenticated at unlock.
    VaultPathMismatch,
    /// The system clock could not provide a supported positive Unix timestamp.
    InvalidSystemTime,
    /// Windows CNG did not provide a fresh nonzero audit identifier.
    IdentifierGenerationFailed,
    /// The retained authenticated pair could not produce a recovery candidate.
    Candidate(VaultMutationErrorV1),
    /// The current target changed or the atomic recovery transaction failed.
    Persistence(VaultSaveTransactionError),
}

/// Result of restoring recovery contents as a new revision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryRestoreReportV1 {
    /// Revision whose settings and entries were selected by the user.
    pub selected_recovery_revision: u64,
    /// Atomic transaction result; its recovery revision is the pre-restore current version.
    pub persistence: VaultSaveTransactionReport,
}

struct PreparedRecoveryRestoreV1 {
    target: PathBuf,
    candidate: Vec<u8>,
    expected_current: ExpectedVaultRevision,
    selected_recovery_revision: u64,
}

/// Returns the deterministic same-directory recovery-file path for a vault target.
pub fn recovery_path_for_vault(target: &Path) -> Result<PathBuf, VaultSaveTransactionError> {
    let file_name = target
        .file_name()
        .ok_or(VaultSaveTransactionError::InvalidRecoveryPath)?;
    let parent = target
        .parent()
        .ok_or(VaultSaveTransactionError::InvalidRecoveryPath)?;
    let mut recovery_name = file_name.to_os_string();
    recovery_name.push(".recovery");
    Ok(parent.join(recovery_name))
}

/// Returns the lock-screen image path only when a strict picture sidecar and bound image exist.
#[must_use]
pub fn picture_unlock_image_for_vault(target: &Path) -> Option<PathBuf> {
    let sidecar_path = picture_unlock_sidecar_path_for_vault(target)?;
    let sidecar = read_regular_file_bounded(&sidecar_path, 4 * 1024).ok()?;
    let info = inspect_picture_unlock_v1(&sidecar).ok()?;
    locate_picture_unlock_image(target, info.image_digest()).map(|(path, _)| path)
}

/// Returns a decoder-friendly image path, copying legacy `.img` data atomically when necessary.
#[must_use]
pub fn prepare_picture_unlock_image_for_display(target: &Path) -> Option<PathBuf> {
    let sidecar_path = picture_unlock_sidecar_path_for_vault(target)?;
    let sidecar = read_regular_file_bounded(&sidecar_path, 4 * 1024).ok()?;
    let info = inspect_picture_unlock_v1(&sidecar).ok()?;
    let (current_path, image) = locate_picture_unlock_image(target, info.image_digest())?;
    if current_path.extension().and_then(|value| value.to_str()) != Some("img") {
        return Some(current_path);
    }
    let display_path = preferred_picture_unlock_image_path(target, info.image_digest(), &image)?;
    replace_encrypted_container_atomically(&display_path, &image, |candidate| candidate == image)
        .ok()?;
    Some(display_path)
}

/// Returns the deterministic same-directory picture-unlock wrapper path.
#[must_use]
pub fn picture_unlock_sidecar_path_for_vault(target: &Path) -> Option<PathBuf> {
    let file_name = target.file_name()?;
    let parent = target.parent()?;
    let mut sidecar_name = file_name.to_os_string();
    sidecar_name.push(PICTURE_UNLOCK_SIDECAR_SUFFIX);
    Some(parent.join(sidecar_name))
}

fn picture_unlock_image_path(target: &Path, digest: [u8; 32], extension: &str) -> Option<PathBuf> {
    let parent = target.parent()?;
    let mut name =
        String::with_capacity(PICTURE_UNLOCK_IMAGE_PREFIX.len() + 64 + extension.len() + 1);
    name.push_str(PICTURE_UNLOCK_IMAGE_PREFIX);
    for byte in digest {
        use std::fmt::Write as _;
        write!(&mut name, "{byte:02x}").ok()?;
    }
    name.push('.');
    name.push_str(extension);
    Some(parent.join(name))
}

fn preferred_picture_unlock_image_path(
    target: &Path,
    digest: [u8; 32],
    image: &[u8],
) -> Option<PathBuf> {
    let extension = if image.starts_with(b"\x89PNG\r\n\x1a\n") {
        "png"
    } else if image.starts_with(&[0xff, 0xd8, 0xff]) {
        "jpg"
    } else {
        return None;
    };
    picture_unlock_image_path(target, digest, extension)
}

fn locate_picture_unlock_image(target: &Path, digest: [u8; 32]) -> Option<(PathBuf, Vec<u8>)> {
    ["png", "jpg", "img"].into_iter().find_map(|extension| {
        let path = picture_unlock_image_path(target, digest, extension)?;
        let image = read_regular_file_bounded(&path, MAX_PICTURE_UNLOCK_IMAGE_LENGTH).ok()?;
        (supported_picture_image(&image) && sha256_digest(&image) == digest)
            .then_some((path, image))
    })
}

fn read_regular_file_bounded(
    path: &Path,
    maximum_length: usize,
) -> Result<Vec<u8>, std::io::Error> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file()
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || metadata.len() == 0
        || metadata.len() > maximum_length as u64
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "unsafe or oversized local file",
        ));
    }
    let bytes = fs::read(path)?;
    if bytes.is_empty() || bytes.len() > maximum_length {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "local file length changed while reading",
        ));
    }
    Ok(bytes)
}

fn supported_picture_image(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\x89PNG\r\n\x1a\n") || bytes.starts_with(&[0xff, 0xd8, 0xff])
}

fn map_picture_image_configuration_read_error(
    error: std::io::Error,
) -> DesktopPictureUnlockConfigurationError {
    if error.kind() == std::io::ErrorKind::InvalidData {
        DesktopPictureUnlockConfigurationError::UnsafeImageFile
    } else {
        DesktopPictureUnlockConfigurationError::ImageRead(error)
    }
}

/// Loads and completely authenticates the current vault and its deterministic recovery sidecar.
///
/// Current and recovery passwords are separate because a recovery created before a master-password
/// change may still require the old password. Successful inspection does not modify either file.
pub fn inspect_recovery_v1(
    target: &Path,
    current_master_password: &SecretBytes,
    recovery_master_password: &SecretBytes,
) -> Result<AuthenticatedRecoveryInspectionV1, RecoveryInspectionError> {
    let _save_lock =
        acquire_vault_save_lock(target).map_err(RecoveryInspectionError::CurrentRead)?;
    let recovery_path = recovery_path_for_vault(target)
        .map_err(|_| RecoveryInspectionError::InvalidRecoveryPath)?;
    let current_container =
        read_existing_container_for_update(target).map_err(RecoveryInspectionError::CurrentRead)?;
    let recovery_container = read_existing_container_for_update(&recovery_path)
        .map_err(RecoveryInspectionError::RecoveryRead)?;
    let current = open_structured_vault_v1(&current_container, current_master_password)
        .map_err(RecoveryInspectionError::CurrentAuthentication)?;
    let recovery = open_structured_vault_v1(&recovery_container, recovery_master_password)
        .map_err(RecoveryInspectionError::RecoveryAuthentication)?;
    if current.opened_vault().vault_id() != recovery.opened_vault().vault_id() {
        return Err(RecoveryInspectionError::VaultIdentityMismatch);
    }
    if !secret_keys_match(
        current.opened_vault().root_key(),
        recovery.opened_vault().root_key(),
    )
    .map_err(|_| RecoveryInspectionError::CryptographicFailure)?
    {
        return Err(RecoveryInspectionError::RootKeyMismatch);
    }
    let expected_current = ExpectedVaultRevision::from_opened(&current);
    let current_revision = current.opened_vault().revision();
    let recovery_revision = recovery.opened_vault().revision();
    let current_entry_count = current.payload().entries().len();
    let recovery_entry_count = recovery.payload().entries().len();
    let current_modified = std::fs::metadata(target)
        .ok()
        .and_then(|metadata| metadata.modified().ok());
    let recovery_modified = std::fs::metadata(&recovery_path)
        .ok()
        .and_then(|metadata| metadata.modified().ok());
    Ok(AuthenticatedRecoveryInspectionV1 {
        target: target.to_path_buf(),
        current_container,
        recovery_container,
        expected_current,
        current_revision,
        recovery_revision,
        current_entry_count,
        recovery_entry_count,
        current_modified,
        recovery_modified,
    })
}

/// Restores the exact contents accepted through [`AuthenticatedRecoveryInspectionV1::confirm`]
/// as a new current revision, then commits through the normal revision/recovery transaction.
///
/// The pre-restore current file becomes the new `.recovery`; no raw revision downgrade occurs.
#[allow(clippy::too_many_arguments)]
pub fn restore_confirmed_recovery_v1<R>(
    confirmation: ConfirmedRecoveryRestoreV1,
    current_master_password: &SecretBytes,
    recovery_master_password: &SecretBytes,
    timestamp_unix_millis: u64,
    audit_event_id: AuditEventId,
    random: &mut R,
) -> Result<RecoveryRestoreReportV1, RecoveryRestoreErrorV1>
where
    R: CryptographicRandomSource,
{
    let prepared = prepare_confirmed_recovery_restore_v1(
        confirmation,
        current_master_password,
        recovery_master_password,
        timestamp_unix_millis,
        audit_event_id,
        random,
    )
    .map_err(RecoveryRestoreErrorV1::Candidate)?;
    let persistence = persist_next_vault_revision_with_recovery(
        &prepared.target,
        &prepared.candidate,
        current_master_password,
        current_master_password,
        prepared.expected_current,
    )
    .map_err(RecoveryRestoreErrorV1::Persistence)?;
    Ok(RecoveryRestoreReportV1 {
        selected_recovery_revision: prepared.selected_recovery_revision,
        persistence,
    })
}

#[allow(clippy::too_many_arguments)]
fn prepare_confirmed_recovery_restore_v1<R>(
    confirmation: ConfirmedRecoveryRestoreV1,
    current_master_password: &SecretBytes,
    recovery_master_password: &SecretBytes,
    timestamp_unix_millis: u64,
    audit_event_id: AuditEventId,
    random: &mut R,
) -> Result<PreparedRecoveryRestoreV1, VaultMutationErrorV1>
where
    R: CryptographicRandomSource,
{
    let inspection = confirmation.inspection;
    let candidate = prepare_restore_vault_from_recovery_v1(
        &inspection.current_container,
        current_master_password,
        &inspection.recovery_container,
        recovery_master_password,
        timestamp_unix_millis,
        audit_event_id,
        random,
    )?;
    Ok(PreparedRecoveryRestoreV1 {
        target: inspection.target,
        candidate,
        expected_current: inspection.expected_current,
        selected_recovery_revision: inspection.recovery_revision,
    })
}

/// Commits an authenticated candidate only if the current identity/revision still matches, while
/// atomically preserving the previous authenticated container as the single recovery version.
///
/// `current_master_password` and `candidate_master_password` may differ, which supports a master
/// password change after its password-free audit event has already advanced the payload revision.
pub fn persist_next_vault_revision_with_recovery(
    target: &Path,
    candidate_container: &[u8],
    current_master_password: &SecretBytes,
    candidate_master_password: &SecretBytes,
    expected: ExpectedVaultRevision,
) -> Result<VaultSaveTransactionReport, VaultSaveTransactionError> {
    persist_next_vault_revision_with_recovery_and_hook(
        target,
        candidate_container,
        current_master_password,
        candidate_master_password,
        expected,
        |_| Ok(()),
    )
}

fn persist_next_vault_revision_with_recovery_and_hook<F>(
    target: &Path,
    candidate_container: &[u8],
    current_master_password: &SecretBytes,
    candidate_master_password: &SecretBytes,
    expected: ExpectedVaultRevision,
    mut stage_hook: F,
) -> Result<VaultSaveTransactionReport, VaultSaveTransactionError>
where
    F: FnMut(VaultSaveStage) -> Result<(), VaultSaveTransactionError>,
{
    let _save_lock =
        acquire_vault_save_lock(target).map_err(VaultSaveTransactionError::Platform)?;
    let current_container =
        read_existing_container_for_update(target).map_err(VaultSaveTransactionError::Platform)?;
    let current = open_structured_vault_v1(&current_container, current_master_password)
        .map_err(VaultSaveTransactionError::CurrentAuthentication)?;
    let current_vault = current.opened_vault();
    if current_vault.vault_id() != expected.vault_id
        || current_vault.revision() != expected.revision
    {
        return Err(VaultSaveTransactionError::RevisionConflict);
    }

    let candidate = open_structured_vault_v1(candidate_container, candidate_master_password)
        .map_err(VaultSaveTransactionError::CandidateAuthentication)?;
    let candidate_vault = candidate.opened_vault();
    if candidate_vault.vault_id() != current_vault.vault_id() {
        return Err(VaultSaveTransactionError::VaultIdentityMismatch);
    }
    let next_revision = current_vault
        .revision()
        .checked_add(1)
        .ok_or(VaultSaveTransactionError::RevisionOverflow)?;
    if candidate_vault.revision() != next_revision {
        return Err(VaultSaveTransactionError::CandidateRevisionMismatch);
    }

    let recovery_path = recovery_path_for_vault(target)?;
    replace_encrypted_container_atomically(&recovery_path, &current_container, |bytes| {
        bytes == current_container
    })
    .map_err(VaultSaveTransactionError::RecoveryWrite)?;
    stage_hook(VaultSaveStage::RecoveryCommitted)?;
    replace_encrypted_container_atomically(target, candidate_container, |bytes| {
        bytes == candidate_container
    })
    .map_err(VaultSaveTransactionError::TargetWrite)?;

    Ok(VaultSaveTransactionReport {
        recovery_revision: current_vault.revision(),
        committed_revision: candidate_vault.revision(),
    })
}

/// Formal non-UI desktop composition of session state and Windows security adapters.
#[derive(Debug)]
pub struct DesktopSecurityRuntime {
    application: ProductionApplication,
    authenticated_container: Option<Vec<u8>>,
    authenticated_target: Option<PathBuf>,
    clipboard: WindowsConditionalClipboard,
    security_events: WindowsSecurityEventMonitor,
    security_monitor_healthy: bool,
    inactivity_deadline: Option<Instant>,
}

impl DesktopSecurityRuntime {
    /// Starts the runtime in the locked state.
    ///
    /// Startup fails if the Windows security-event monitor cannot be established. This avoids
    /// running an eventually unlockable desktop process without lock/suspend notifications.
    pub fn start(
        authorization_policy: AuthorizationPolicy,
    ) -> Result<Self, WindowsSecurityEventMonitorError> {
        let security_events = WindowsSecurityEventMonitor::start()?;
        let clipboard = WindowsConditionalClipboard::new(security_events.clipboard_owner());
        let application = VaultApplicationService::new(
            SystemMonotonicClock::new(),
            WindowsCngIdSource,
            authorization_policy,
        );
        Ok(Self {
            application,
            authenticated_container: None,
            authenticated_target: None,
            clipboard,
            security_events,
            security_monitor_healthy: true,
            inactivity_deadline: None,
        })
    }

    /// Safely reads and authenticates one vault before creating the unique unlocked context.
    ///
    /// Security events are drained both before and after the potentially expensive Argon2id work.
    /// An event at either boundary aborts the request; an event arriving during authentication also
    /// drops the newly opened root-key context before this method returns. Once the monitor channel
    /// disconnects, this runtime never permits another unlock.
    pub fn unlock_from_path(
        &mut self,
        target: &Path,
        master_password: &SecretBytes,
    ) -> Result<UnlockReport, DesktopUnlockError> {
        self.unlock_from_path_with_expected_id(target, master_password, None)
    }

    /// Configures a picture gesture without changing the encrypted vault or text credential.
    pub fn configure_picture_unlock(
        &mut self,
        target: &Path,
        source_image: &Path,
        points: &[(f32, f32)],
        current_password: &SecretBytes,
    ) -> Result<DesktopPictureUnlockConfigurationReport, DesktopPictureUnlockConfigurationError>
    {
        let before = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(before) {
            return Err(DesktopPictureUnlockConfigurationError::InterruptedBeforeCommit(before));
        }
        if self.application.status() != SessionStatus::Unlocked {
            return Err(DesktopPictureUnlockConfigurationError::VaultLocked);
        }
        if self.authenticated_target.as_deref() != Some(target) {
            return Err(DesktopPictureUnlockConfigurationError::VaultPathMismatch);
        }
        let gesture = encode_picture_gesture(points)
            .map_err(DesktopPictureUnlockConfigurationError::InvalidGesture)?;
        let image = read_regular_file_bounded(source_image, MAX_PICTURE_UNLOCK_IMAGE_LENGTH)
            .map_err(map_picture_image_configuration_read_error)?;
        if !supported_picture_image(&image) {
            return Err(DesktopPictureUnlockConfigurationError::UnsupportedImageFormat);
        }

        let _save_lock = acquire_vault_save_lock(target)
            .map_err(DesktopPictureUnlockConfigurationError::VaultRead)?;
        let current = read_existing_container_for_update(target)
            .map_err(DesktopPictureUnlockConfigurationError::VaultRead)?;
        if self.authenticated_container.as_deref() != Some(current.as_slice()) {
            return Err(DesktopPictureUnlockConfigurationError::CurrentRevisionChanged);
        }
        let opened = open_structured_vault_v1(&current, current_password)
            .map_err(DesktopPictureUnlockConfigurationError::CurrentPasswordAuthentication)?;
        let sidecar = create_picture_unlock_v1(
            opened.opened_vault().vault_id(),
            &image,
            &gesture,
            current_password,
            KdfParameters::default(),
            &mut WindowsCngRandomSource,
        )
        .map_err(DesktopPictureUnlockConfigurationError::Wrapper)?;
        let info = inspect_picture_unlock_v1(&sidecar)
            .map_err(|_| DesktopPictureUnlockConfigurationError::InvalidSidecarPath)?;
        let image_path = preferred_picture_unlock_image_path(target, info.image_digest(), &image)
            .ok_or(DesktopPictureUnlockConfigurationError::InvalidSidecarPath)?;
        let sidecar_path = picture_unlock_sidecar_path_for_vault(target)
            .ok_or(DesktopPictureUnlockConfigurationError::InvalidSidecarPath)?;
        replace_encrypted_container_atomically(&image_path, &image, |candidate| candidate == image)
            .map_err(DesktopPictureUnlockConfigurationError::ImageWrite)?;
        replace_encrypted_container_atomically(&sidecar_path, &sidecar, |candidate| {
            candidate == sidecar
        })
        .map_err(DesktopPictureUnlockConfigurationError::SidecarWrite)?;

        let after = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(after) {
            return Err(DesktopPictureUnlockConfigurationError::CommittedThenInterrupted(after));
        }
        let _activity_recorded = self.record_user_activity();
        Ok(DesktopPictureUnlockConfigurationReport {
            image_path,
            sidecar_path,
        })
    }

    /// Opens the bound sidecar and then uses its recovered text credential on the same vault.
    pub fn unlock_from_picture(
        &mut self,
        target: &Path,
        points: &[(f32, f32)],
    ) -> Result<UnlockReport, DesktopPictureUnlockError> {
        let gesture =
            encode_picture_gesture(points).map_err(DesktopPictureUnlockError::InvalidGesture)?;
        let sidecar_path = picture_unlock_sidecar_path_for_vault(target)
            .ok_or(DesktopPictureUnlockError::InvalidSidecarPath)?;
        let sidecar = read_existing_container_for_update(&sidecar_path)
            .map_err(DesktopPictureUnlockError::SidecarRead)?;
        let info = inspect_picture_unlock_v1(&sidecar).map_err(|error| {
            DesktopPictureUnlockError::Authentication(PictureUnlockOpenError::Format(error))
        })?;
        let (_image_path, image) = locate_picture_unlock_image(target, info.image_digest())
            .ok_or(DesktopPictureUnlockError::UnsafeImageFile)?;
        let opened = open_picture_unlock_v1(&sidecar, &image, &gesture)
            .map_err(DesktopPictureUnlockError::Authentication)?;
        self.unlock_from_path_with_expected_id(
            target,
            &opened.into_recovery_password(),
            Some(info.vault_id()),
        )
        .map_err(DesktopPictureUnlockError::Vault)
    }

    fn unlock_from_path_with_expected_id(
        &mut self,
        target: &Path,
        master_password: &SecretBytes,
        expected_vault_id: Option<VaultId>,
    ) -> Result<UnlockReport, DesktopUnlockError> {
        if self.application.status() == SessionStatus::Unlocked {
            return Err(DesktopUnlockError::Application(
                VaultUnlockError::AlreadyUnlocked,
            ));
        }
        let before = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(before) {
            return Err(DesktopUnlockError::InterruptedBySecurityEvent(before));
        }

        let _save_lock = acquire_vault_save_lock(target).map_err(DesktopUnlockError::Platform)?;
        let container =
            read_existing_container_for_update(target).map_err(DesktopUnlockError::Platform)?;
        let report = if let Some(expected_vault_id) = expected_vault_id {
            self.application.unlock_matching_vault_id(
                &container,
                master_password,
                expected_vault_id,
            )
        } else {
            self.application.unlock(&container, master_password)
        }
        .map_err(DesktopUnlockError::Application)?;

        let after = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(after) {
            return Err(DesktopUnlockError::InterruptedBySecurityEvent(after));
        }
        self.authenticated_container = Some(container);
        self.authenticated_target = Some(target.to_path_buf());
        if !self.record_user_activity() {
            return Err(DesktopUnlockError::InactivityDeadlineUnavailable);
        }
        Ok(report)
    }

    /// Returns minimal authenticated entry metadata for the unlocked desktop UI.
    ///
    /// Security events are checked on both sides. If authority changes while the view is copied,
    /// the temporary result is dropped and the UI receives no metadata.
    pub fn authenticated_entry_summaries(
        &mut self,
    ) -> Result<Vec<AuthenticatedEntrySummary>, DesktopVaultViewError> {
        let before = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(before) {
            return Err(DesktopVaultViewError::InterruptedBySecurityEvent(before));
        }
        let result = self.application.authenticated_entry_summaries();
        let after = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(after) {
            drop(result);
            return Err(DesktopVaultViewError::InterruptedBySecurityEvent(after));
        }
        result.map_err(DesktopVaultViewError::Application)
    }

    /// Returns password-free audit metadata from the authenticated HMAC-verified chain.
    pub fn authenticated_audit_event_summaries(
        &mut self,
        query: &str,
    ) -> Result<Vec<AuthenticatedAuditEventSummary>, DesktopVaultViewError> {
        let before = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(before) {
            return Err(DesktopVaultViewError::InterruptedBySecurityEvent(before));
        }
        let result = self.application.authenticated_audit_event_summaries(query);
        let after = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(after) {
            drop(result);
            return Err(DesktopVaultViewError::InterruptedBySecurityEvent(after));
        }
        result.map_err(DesktopVaultViewError::Application)
    }

    /// Returns password-free history metadata for one authenticated entry.
    pub fn authenticated_history_summaries(
        &mut self,
        entry_id: EntryId,
    ) -> Result<Vec<AuthenticatedHistorySummary>, DesktopVaultViewError> {
        let before = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(before) {
            return Err(DesktopVaultViewError::InterruptedBySecurityEvent(before));
        }
        let result = self.application.authenticated_history_summaries(entry_id);
        let after = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(after) {
            drop(result);
            return Err(DesktopVaultViewError::InterruptedBySecurityEvent(after));
        }
        result.map_err(DesktopVaultViewError::Application)
    }

    /// Returns authenticated non-secret vault settings for the unlocked UI.
    pub fn authenticated_settings(&mut self) -> Result<VaultSettingsV1, DesktopVaultViewError> {
        let before = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(before) {
            return Err(DesktopVaultViewError::InterruptedBySecurityEvent(before));
        }
        let result = self.application.authenticated_settings();
        let after = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(after) {
            return Err(DesktopVaultViewError::InterruptedBySecurityEvent(after));
        }
        result.map_err(DesktopVaultViewError::Application)
    }

    /// Searches authenticated entry names in memory without persisting the query.
    pub fn search_entry_summaries(
        &mut self,
        query: &str,
    ) -> Result<Vec<AuthenticatedEntrySummary>, DesktopVaultViewError> {
        let mut summaries = self.authenticated_entry_summaries()?;
        let normalized_query = query.trim().to_lowercase();
        if normalized_query.is_empty() {
            return Ok(summaries);
        }
        summaries.retain(|entry| entry.name().to_lowercase().contains(&normalized_query));
        Ok(summaries)
    }

    /// Authenticates the current/recovery pair without mutating either file.
    pub fn inspect_recovery(
        &mut self,
        target: &Path,
        current_master_password: &SecretBytes,
        recovery_master_password: &SecretBytes,
    ) -> Result<AuthenticatedRecoveryInspectionV1, DesktopRecoveryInspectionError> {
        let before = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(before) {
            return Err(DesktopRecoveryInspectionError::InterruptedBySecurityEvent(
                before,
            ));
        }
        let current_container = self
            .authenticated_container
            .as_ref()
            .ok_or(DesktopRecoveryInspectionError::VaultLocked)?;
        if self.authenticated_target.as_deref() != Some(target) {
            return Err(DesktopRecoveryInspectionError::VaultPathMismatch);
        }
        let inspection =
            inspect_recovery_v1(target, current_master_password, recovery_master_password)
                .map_err(DesktopRecoveryInspectionError::Inspection)?;
        if inspection.current_container != *current_container {
            let _lock_report = self.lock(LockReason::SecurityFailure);
            return Err(DesktopRecoveryInspectionError::CurrentRevisionChanged);
        }
        let after = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(after) {
            drop(inspection);
            return Err(DesktopRecoveryInspectionError::InterruptedBySecurityEvent(
                after,
            ));
        }
        Ok(inspection)
    }

    /// Restores the exact inspected recovery contents as a new revision. The unlocked session is
    /// always closed after persistence because its retained container is then stale.
    pub fn restore_recovery(
        &mut self,
        inspection: AuthenticatedRecoveryInspectionV1,
        current_master_password: &SecretBytes,
        recovery_master_password: &SecretBytes,
    ) -> Result<RecoveryRestoreReportV1, DesktopRecoveryRestoreError> {
        let before = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(before) {
            return Err(DesktopRecoveryRestoreError::InterruptedBeforeCommit(before));
        }
        let current_container = self
            .authenticated_container
            .as_ref()
            .ok_or(DesktopRecoveryRestoreError::VaultLocked)?;
        if self.authenticated_target.as_deref() != Some(inspection.target.as_path()) {
            return Err(DesktopRecoveryRestoreError::VaultPathMismatch);
        }
        if inspection.current_container != *current_container {
            return Err(DesktopRecoveryRestoreError::VaultPathMismatch);
        }
        let timestamp_unix_millis =
            unix_timestamp_millis().ok_or(DesktopRecoveryRestoreError::InvalidSystemTime)?;
        let mut random = WindowsCngRandomSource;
        let audit_event_id = next_audit_event_id(&mut random, None)
            .ok_or(DesktopRecoveryRestoreError::IdentifierGenerationFailed)?;
        let prepared = prepare_confirmed_recovery_restore_v1(
            inspection.confirm(),
            current_master_password,
            recovery_master_password,
            timestamp_unix_millis,
            audit_event_id,
            &mut random,
        )
        .map_err(DesktopRecoveryRestoreError::Candidate)?;

        let after_preparation = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(after_preparation) {
            return Err(DesktopRecoveryRestoreError::InterruptedBeforeCommit(
                after_preparation,
            ));
        }
        let persistence = persist_next_vault_revision_with_recovery(
            &prepared.target,
            &prepared.candidate,
            current_master_password,
            current_master_password,
            prepared.expected_current,
        );
        let _lock_report = self.lock(LockReason::Explicit);
        let persistence = persistence.map_err(DesktopRecoveryRestoreError::Persistence)?;
        Ok(RecoveryRestoreReportV1 {
            selected_recovery_revision: prepared.selected_recovery_revision,
            persistence,
        })
    }

    /// Obtains authenticated name and hint metadata for one secondary-protected entry.
    ///
    /// A standard entry returns `SecondaryPasswordNotRequired`, which lets the caller select the
    /// standard lease path without trusting a UI-provided protection flag.
    pub fn secondary_password_challenge(
        &mut self,
        entry_id: EntryId,
    ) -> Result<SecondaryPasswordChallenge, DesktopSecondaryChallengeError> {
        let before = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(before) {
            return Err(DesktopSecondaryChallengeError::InterruptedBySecurityEvent(
                before,
            ));
        }
        let result = self.application.secondary_password_challenge(entry_id);
        let after = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(after) {
            drop(result);
            return Err(DesktopSecondaryChallengeError::InterruptedBySecurityEvent(
                after,
            ));
        }
        result.map_err(DesktopSecondaryChallengeError::Application)
    }

    /// Creates, atomically persists, and installs one password entry without retaining the master
    /// password in the unlocked session.
    pub fn create_entry(
        &mut self,
        target: &Path,
        input: DesktopNewEntry,
    ) -> Result<DesktopEntryCreationReport, DesktopEntryCreationError> {
        let before = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(before) {
            return Err(DesktopEntryCreationError::InterruptedBeforeCommit(before));
        }
        let current_container = self
            .authenticated_container
            .as_ref()
            .ok_or(DesktopEntryCreationError::VaultLocked)?;
        if self.authenticated_target.as_deref() != Some(target) {
            return Err(DesktopEntryCreationError::VaultPathMismatch);
        }
        let timestamp_unix_millis =
            unix_timestamp_millis().ok_or(DesktopEntryCreationError::InvalidSystemTime)?;
        let expires_at_unix_millis = validity_deadline(timestamp_unix_millis, input.validity_days)
            .map_err(|()| DesktopEntryCreationError::InvalidValidityDays)?;
        let mut random = WindowsCngRandomSource;
        let entry_id = next_entry_id(&mut random)?;
        let audit_event_id = next_audit_event_id(&mut random, Some(entry_id))
            .ok_or(DesktopEntryCreationError::IdentifierGenerationFailed)?;
        let mut metadata = EntryMetadataV1::new(
            input.name,
            input.username,
            String::new(),
            String::new(),
            Vec::new(),
        )
        .map_err(DesktopEntryCreationError::Metadata)?;
        metadata
            .set_expires_at_unix_millis(expires_at_unix_millis)
            .map_err(DesktopEntryCreationError::Metadata)?;
        metadata
            .set_credential_file_name(input.credential_file_name)
            .map_err(DesktopEntryCreationError::Metadata)?;
        let secret =
            EntrySecretV1::new(input.password, None).map_err(DesktopEntryCreationError::Secret)?;
        let protection = match input.secondary {
            Some(secondary) => NewEntryProtectionV1::SecondaryPassword {
                hint: secondary.hint,
                kdf_parameters: KdfParameters::default(),
                secondary_password: secondary.password,
            },
            None => NewEntryProtectionV1::Standard,
        };
        let prepared = self
            .application
            .prepare_entry_creation(
                current_container,
                entry_id,
                timestamp_unix_millis,
                metadata,
                secret,
                protection,
                audit_event_id,
                &mut random,
            )
            .map_err(DesktopEntryCreationError::Preparation)?;

        let after_preparation = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(after_preparation) {
            return Err(DesktopEntryCreationError::InterruptedBeforeCommit(
                after_preparation,
            ));
        }
        let current_container = self
            .authenticated_container
            .as_ref()
            .ok_or(DesktopEntryCreationError::VaultLocked)?;
        persist_prepared_entry_update(target, current_container, prepared.candidate_container())
            .map_err(DesktopEntryCreationError::Persistence)?;
        let committed_container = prepared.candidate_container().to_vec();
        let summary = match self.application.commit_persisted_entry_creation(prepared) {
            Ok(summary) => summary,
            Err(error) => {
                let _lock_report = self.application.lock(LockReason::SecurityFailure);
                self.authenticated_container = None;
                self.authenticated_target = None;
                return Err(DesktopEntryCreationError::Commit(error));
            }
        };
        self.authenticated_container = Some(committed_container);

        let after_commit = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(after_commit) {
            return Err(DesktopEntryCreationError::CommittedThenInterrupted(
                after_commit,
            ));
        }
        Ok(DesktopEntryCreationReport { summary })
    }

    /// Modifies and atomically persists one authenticated entry without retaining the master
    /// password. Protection mode is preserved; protected entries require their current secondary
    /// password even for metadata-only changes.
    pub fn modify_entry(
        &mut self,
        target: &Path,
        input: DesktopEntryUpdate,
    ) -> Result<DesktopEntryModificationReport, DesktopEntryModificationError> {
        let before = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(before) {
            return Err(DesktopEntryModificationError::InterruptedBeforeCommit(
                before,
            ));
        }
        let current_container = self
            .authenticated_container
            .as_ref()
            .ok_or(DesktopEntryModificationError::VaultLocked)?;
        if self.authenticated_target.as_deref() != Some(target) {
            return Err(DesktopEntryModificationError::VaultPathMismatch);
        }
        let timestamp_unix_millis =
            unix_timestamp_millis().ok_or(DesktopEntryModificationError::InvalidSystemTime)?;
        let expiry_update = match input.expiry_update {
            DesktopExpiryUpdate::Keep => None,
            DesktopExpiryUpdate::Permanent => Some(None),
            DesktopExpiryUpdate::ValidForDays(days) => Some(Some(
                validity_deadline(timestamp_unix_millis, Some(days))
                    .map_err(|()| DesktopEntryModificationError::InvalidValidityDays)?
                    .ok_or(DesktopEntryModificationError::InvalidValidityDays)?,
            )),
        };
        let mut random = WindowsCngRandomSource;
        let (audit_event_id, history_id, prune_audit_event_id) =
            next_modification_ids(&mut random, input.entry_id)?;
        let replacement_secret = input
            .replacement_password
            .map(|password| EntrySecretV1::new(password, None))
            .transpose()
            .map_err(DesktopEntryModificationError::Secret)?;
        let prepared = self
            .application
            .prepare_entry_modification(
                current_container,
                input.entry_id,
                timestamp_unix_millis,
                input.name,
                input.username,
                expiry_update,
                input.credential_file_name_update,
                replacement_secret,
                input.secondary_password,
                audit_event_id,
                Some((history_id, prune_audit_event_id)),
                &mut random,
            )
            .map_err(DesktopEntryModificationError::Preparation)?;
        self.persist_and_commit_entry_modification(target, prepared)
    }

    /// Re-authenticates and cryptographically deletes one or all history snapshots.
    #[allow(clippy::too_many_arguments)]
    pub fn prune_entry_history(
        &mut self,
        target: &Path,
        entry_id: EntryId,
        selection: HistoryPruneSelectionV1,
        master_password: &SecretBytes,
        secondary_password: Option<SecretBytes>,
    ) -> Result<DesktopEntryModificationReport, DesktopEntryModificationError> {
        let before = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(before) {
            return Err(DesktopEntryModificationError::InterruptedBeforeCommit(
                before,
            ));
        }
        let current_container = self
            .authenticated_container
            .as_ref()
            .ok_or(DesktopEntryModificationError::VaultLocked)?;
        if self.authenticated_target.as_deref() != Some(target) {
            return Err(DesktopEntryModificationError::VaultPathMismatch);
        }
        drop(
            open_structured_vault_v1(current_container, master_password).map_err(|error| {
                DesktopEntryModificationError::Preparation(
                    EntryModificationPreparationError::Mutation(VaultMutationErrorV1::Open(error)),
                )
            })?,
        );
        let timestamp_unix_millis =
            unix_timestamp_millis().ok_or(DesktopEntryModificationError::InvalidSystemTime)?;
        let mut random = WindowsCngRandomSource;
        let audit_event_id = next_audit_event_id(&mut random, Some(entry_id))
            .ok_or(DesktopEntryModificationError::IdentifierGenerationFailed)?;
        let prepared = self
            .application
            .prepare_history_prune(
                current_container,
                entry_id,
                selection,
                secondary_password,
                timestamp_unix_millis,
                audit_event_id,
                &mut random,
            )
            .map_err(DesktopEntryModificationError::Preparation)?;
        self.persist_and_commit_entry_modification(target, prepared)
    }

    /// Re-authenticates and restores one encrypted history snapshot as the current password.
    pub fn restore_entry_history(
        &mut self,
        target: &Path,
        entry_id: EntryId,
        selected_history_id: HistoryId,
        master_password: &SecretBytes,
        secondary_password: Option<SecretBytes>,
    ) -> Result<DesktopEntryModificationReport, DesktopEntryModificationError> {
        let before = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(before) {
            return Err(DesktopEntryModificationError::InterruptedBeforeCommit(
                before,
            ));
        }
        let current_container = self
            .authenticated_container
            .as_ref()
            .ok_or(DesktopEntryModificationError::VaultLocked)?;
        if self.authenticated_target.as_deref() != Some(target) {
            return Err(DesktopEntryModificationError::VaultPathMismatch);
        }
        drop(
            open_structured_vault_v1(current_container, master_password).map_err(|error| {
                DesktopEntryModificationError::Preparation(
                    EntryModificationPreparationError::Mutation(VaultMutationErrorV1::Open(error)),
                )
            })?,
        );
        let timestamp_unix_millis =
            unix_timestamp_millis().ok_or(DesktopEntryModificationError::InvalidSystemTime)?;
        let mut random = WindowsCngRandomSource;
        let (audit_event_id, replacement_history_id, prune_audit_event_id) =
            next_modification_ids(&mut random, entry_id)?;
        let prepared = self
            .application
            .prepare_history_restore(
                current_container,
                entry_id,
                selected_history_id,
                secondary_password,
                timestamp_unix_millis,
                audit_event_id,
                Some((replacement_history_id, prune_audit_event_id)),
                &mut random,
            )
            .map_err(DesktopEntryModificationError::Preparation)?;
        self.persist_and_commit_entry_modification(target, prepared)
    }

    fn persist_and_commit_entry_modification(
        &mut self,
        target: &Path,
        prepared: PreparedEntryModificationV1,
    ) -> Result<DesktopEntryModificationReport, DesktopEntryModificationError> {
        let after_preparation = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(after_preparation) {
            return Err(DesktopEntryModificationError::InterruptedBeforeCommit(
                after_preparation,
            ));
        }
        let current_container = self
            .authenticated_container
            .as_ref()
            .ok_or(DesktopEntryModificationError::VaultLocked)?;
        persist_prepared_entry_update(target, current_container, prepared.candidate_container())
            .map_err(DesktopEntryModificationError::Persistence)?;
        let committed_container = prepared.candidate_container().to_vec();
        let summary = match self
            .application
            .commit_persisted_entry_modification(prepared)
        {
            Ok(summary) => summary,
            Err(error) => {
                let _lock_report = self.application.lock(LockReason::SecurityFailure);
                self.authenticated_container = None;
                self.authenticated_target = None;
                return Err(DesktopEntryModificationError::Commit(error));
            }
        };
        self.authenticated_container = Some(committed_container);

        let after_commit = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(after_commit) {
            return Err(DesktopEntryModificationError::CommittedThenInterrupted(
                after_commit,
            ));
        }
        Ok(DesktopEntryModificationReport { summary })
    }

    /// Cryptographically deletes and atomically persists one authenticated entry. The caller must
    /// confirm the exact authenticated name; protected entries also require the secondary password.
    pub fn delete_entry(
        &mut self,
        target: &Path,
        entry_id: EntryId,
        confirmation_name: &str,
        secondary_password: Option<SecretBytes>,
    ) -> Result<DesktopEntryDeletionReport, DesktopEntryDeletionError> {
        let before = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(before) {
            return Err(DesktopEntryDeletionError::InterruptedBeforeCommit(before));
        }
        let current_container = self
            .authenticated_container
            .as_ref()
            .ok_or(DesktopEntryDeletionError::VaultLocked)?;
        if self.authenticated_target.as_deref() != Some(target) {
            return Err(DesktopEntryDeletionError::VaultPathMismatch);
        }
        let timestamp_unix_millis =
            unix_timestamp_millis().ok_or(DesktopEntryDeletionError::InvalidSystemTime)?;
        let mut random = WindowsCngRandomSource;
        let audit_event_id = next_audit_event_id(&mut random, Some(entry_id))
            .ok_or(DesktopEntryDeletionError::IdentifierGenerationFailed)?;
        let prepared = self
            .application
            .prepare_entry_deletion(
                current_container,
                entry_id,
                confirmation_name,
                timestamp_unix_millis,
                secondary_password,
                audit_event_id,
                &mut random,
            )
            .map_err(DesktopEntryDeletionError::Preparation)?;

        let after_preparation = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(after_preparation) {
            return Err(DesktopEntryDeletionError::InterruptedBeforeCommit(
                after_preparation,
            ));
        }
        let current_container = self
            .authenticated_container
            .as_ref()
            .ok_or(DesktopEntryDeletionError::VaultLocked)?;
        persist_prepared_entry_update(target, current_container, prepared.candidate_container())
            .map_err(DesktopEntryDeletionError::Persistence)?;
        let committed_container = prepared.candidate_container().to_vec();
        let summary = match self.application.commit_persisted_entry_deletion(prepared) {
            Ok(summary) => summary,
            Err(error) => {
                let _lock_report = self.application.lock(LockReason::SecurityFailure);
                self.authenticated_container = None;
                self.authenticated_target = None;
                return Err(DesktopEntryDeletionError::Commit(error));
            }
        };
        self.authenticated_container = Some(committed_container);

        let after_commit = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(after_commit) {
            return Err(DesktopEntryDeletionError::CommittedThenInterrupted(
                after_commit,
            ));
        }
        Ok(DesktopEntryDeletionReport { summary })
    }

    /// Persists user settings inside the authenticated encrypted vault while preserving the
    /// clipboard timeout not represented by this UI request.
    pub fn change_settings(
        &mut self,
        target: &Path,
        update: DesktopSettingsUpdate,
    ) -> Result<DesktopSettingsChangeReport, DesktopSettingsChangeError> {
        let before = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(before) {
            return Err(DesktopSettingsChangeError::InterruptedBeforeCommit(before));
        }
        let current_container = self
            .authenticated_container
            .as_ref()
            .ok_or(DesktopSettingsChangeError::VaultLocked)?;
        if self.authenticated_target.as_deref() != Some(target) {
            return Err(DesktopSettingsChangeError::VaultPathMismatch);
        }
        let next_deadline = next_inactivity_deadline(Instant::now(), update.auto_lock_seconds)
            .ok_or(DesktopSettingsChangeError::InactivityDeadlineUnavailable)?;
        let current_settings = self
            .application
            .authenticated_settings()
            .map_err(|_| DesktopSettingsChangeError::VaultLocked)?;
        let new_settings = VaultSettingsV1::new(
            update.theme,
            update.accent_rgb,
            update.auto_lock_seconds,
            current_settings.clipboard_clear_seconds(),
            update.floating_ball_enabled,
            update.motion_effects_enabled,
            if update.history_enabled {
                PasswordHistoryPolicyV1::enabled(10, 365)
                    .map_err(DesktopSettingsChangeError::Settings)?
            } else {
                PasswordHistoryPolicyV1::Disabled
            },
        )
        .map_err(DesktopSettingsChangeError::Settings)?;
        let timestamp_unix_millis =
            unix_timestamp_millis().ok_or(DesktopSettingsChangeError::InvalidSystemTime)?;
        let mut random = WindowsCngRandomSource;
        let audit_event_id = next_audit_event_id(&mut random, None)
            .ok_or(DesktopSettingsChangeError::IdentifierGenerationFailed)?;
        let prepared = self
            .application
            .prepare_settings_change(
                current_container,
                new_settings,
                timestamp_unix_millis,
                audit_event_id,
                &mut random,
            )
            .map_err(DesktopSettingsChangeError::Preparation)?;

        let after_preparation = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(after_preparation) {
            return Err(DesktopSettingsChangeError::InterruptedBeforeCommit(
                after_preparation,
            ));
        }
        let current_container = self
            .authenticated_container
            .as_ref()
            .ok_or(DesktopSettingsChangeError::VaultLocked)?;
        persist_prepared_entry_update(target, current_container, prepared.candidate_container())
            .map_err(DesktopSettingsChangeError::Persistence)?;
        let committed_container = prepared.candidate_container().to_vec();
        let summary = match self.application.commit_persisted_settings_change(prepared) {
            Ok(summary) => summary,
            Err(error) => {
                let _lock_report = self.lock(LockReason::SecurityFailure);
                return Err(DesktopSettingsChangeError::Commit(error));
            }
        };
        self.authenticated_container = Some(committed_container);
        self.inactivity_deadline = Some(next_deadline);

        let after_commit = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(after_commit) {
            return Err(DesktopSettingsChangeError::CommittedThenInterrupted(
                after_commit,
            ));
        }
        Ok(DesktopSettingsChangeReport { summary })
    }

    /// Rewraps the unchanged vault root under a new master password, commits the next revision,
    /// keeps the previous revision in `.recovery`, and locks the live session on success.
    pub fn change_master_password(
        &mut self,
        target: &Path,
        current_master_password: &SecretBytes,
        new_master_password: &SecretBytes,
    ) -> Result<DesktopMasterPasswordChangeReport, DesktopMasterPasswordChangeError> {
        let before = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(before) {
            return Err(DesktopMasterPasswordChangeError::InterruptedBeforeCommit(
                before,
            ));
        }
        let current_container = self
            .authenticated_container
            .as_ref()
            .ok_or(DesktopMasterPasswordChangeError::VaultLocked)?;
        if self.authenticated_target.as_deref() != Some(target) {
            return Err(DesktopMasterPasswordChangeError::VaultPathMismatch);
        }
        if let Err(error) = validate_master_password(new_master_password) {
            return Err(match error {
                MasterPasswordValidationError::TooShort => {
                    DesktopMasterPasswordChangeError::NewPasswordTooShort
                }
                MasterPasswordValidationError::TooLong => {
                    DesktopMasterPasswordChangeError::NewPasswordTooLong
                }
                MasterPasswordValidationError::NotUtf8 => {
                    DesktopMasterPasswordChangeError::NewPasswordIsNotUtf8
                }
            });
        }
        if current_master_password.expose_secret() == new_master_password.expose_secret() {
            return Err(DesktopMasterPasswordChangeError::PasswordUnchanged);
        }
        let current_revision = self
            .application
            .unlocked_summary()
            .ok_or(DesktopMasterPasswordChangeError::VaultLocked)?
            .revision();
        let timestamp_unix_millis =
            unix_timestamp_millis().ok_or(DesktopMasterPasswordChangeError::InvalidSystemTime)?;
        let mut random = WindowsCngRandomSource;
        let audit_event_id = next_audit_event_id(&mut random, None)
            .ok_or(DesktopMasterPasswordChangeError::IdentifierGenerationFailed)?;
        let candidate = prepare_master_password_change_v1(
            current_container,
            current_master_password,
            new_master_password,
            KdfParameters::default(),
            audit_event_id,
            timestamp_unix_millis,
            &mut random,
        )
        .map_err(DesktopMasterPasswordChangeError::Candidate)?;
        let candidate_revision = open_structured_vault_v1(&candidate, new_master_password)
            .map_err(DesktopMasterPasswordChangeError::Candidate)?
            .opened_vault()
            .revision();
        if current_revision.checked_add(1) != Some(candidate_revision) {
            return Err(DesktopMasterPasswordChangeError::CandidateInvariantFailed);
        }

        let after_preparation = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(after_preparation) {
            return Err(DesktopMasterPasswordChangeError::InterruptedBeforeCommit(
                after_preparation,
            ));
        }
        let expected_current = self
            .authenticated_container
            .as_ref()
            .ok_or(DesktopMasterPasswordChangeError::VaultLocked)?;
        persist_prepared_entry_update(target, expected_current, &candidate)
            .map_err(DesktopMasterPasswordChangeError::Persistence)?;
        let _lock_report = self.lock(LockReason::Explicit);
        Ok(DesktopMasterPasswordChangeReport {
            recovery_revision: current_revision,
            committed_revision: candidate_revision,
        })
    }

    /// Issues a bounded lease for an authenticated standard entry.
    pub fn issue_entry_lease(
        &mut self,
        entry_id: EntryId,
        actions: AllowedActions,
        source: AuthorizationSource,
        lifetime: core::time::Duration,
        lease_use: LeaseUse,
    ) -> Result<LeaseGrant, DesktopEntryLeaseError> {
        let before = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(before) {
            return Err(DesktopEntryLeaseError::InterruptedBySecurityEvent(before));
        }
        let result = self
            .application
            .issue_entry_lease(entry_id, actions, source, lifetime, lease_use);
        let after = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(after) {
            return Err(DesktopEntryLeaseError::InterruptedBySecurityEvent(after));
        }
        result.map_err(DesktopEntryLeaseError::Application)
    }

    /// Authenticates a protected entry and issues a bounded lease without retaining its password.
    ///
    /// Windows security events are drained before and after Argon2id. If authority is lowered while
    /// verification runs, the post-check locks the application and clears the newly retained DEK.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_secondary_authenticated_entry_lease(
        &mut self,
        entry_id: EntryId,
        secondary_password: &SecretBytes,
        actions: AllowedActions,
        source: AuthorizationSource,
        lifetime: core::time::Duration,
        lease_use: LeaseUse,
    ) -> Result<LeaseGrant, DesktopEntryLeaseError> {
        let before = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(before) {
            return Err(DesktopEntryLeaseError::InterruptedBySecurityEvent(before));
        }
        let result = self.application.issue_secondary_authenticated_entry_lease(
            entry_id,
            secondary_password,
            actions,
            source,
            lifetime,
            lease_use,
        );
        let after = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(after) {
            return Err(DesktopEntryLeaseError::InterruptedBySecurityEvent(after));
        }
        result.map_err(DesktopEntryLeaseError::Application)
    }

    /// Opens a password only after lease authorization and a final Windows-event check.
    ///
    /// If a lock event arrives after decryption, the temporary `AuthorizedEntrySecret` is dropped
    /// instead of being returned to the caller.
    pub fn open_entry_secret_with_lease(
        &mut self,
        lease_id: LeaseId,
        entry_id: EntryId,
        action: AuthorizationAction,
    ) -> Result<AuthorizedEntrySecret, DesktopEntrySecretError> {
        let before = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(before) {
            return Err(DesktopEntrySecretError::InterruptedBySecurityEvent(before));
        }
        let result = self
            .application
            .open_entry_secret_with_lease(lease_id, entry_id, action);
        let after = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(after) {
            drop(result);
            return Err(DesktopEntrySecretError::InterruptedBySecurityEvent(after));
        }
        result.map_err(DesktopEntrySecretError::Application)
    }

    /// Re-authenticates the current vault, authorizes reveal, and opens one historical password.
    pub fn reveal_history_password(
        &mut self,
        entry_id: EntryId,
        history_id: HistoryId,
        master_password: &SecretBytes,
        secondary_password: Option<&SecretBytes>,
    ) -> Result<AuthorizedEntrySecret, DesktopHistoryRevealError> {
        let before = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(before) {
            return Err(DesktopHistoryRevealError::InterruptedBySecurityEvent(
                before,
            ));
        }
        let current_container = self
            .authenticated_container
            .as_ref()
            .ok_or(DesktopHistoryRevealError::VaultLocked)?;
        drop(
            open_structured_vault_v1(current_container, master_password)
                .map_err(DesktopHistoryRevealError::MasterAuthentication)?,
        );
        let after_authentication = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(after_authentication)
        {
            return Err(DesktopHistoryRevealError::InterruptedBySecurityEvent(
                after_authentication,
            ));
        }
        let grant = match secondary_password {
            Some(password) => self.application.issue_secondary_authenticated_entry_lease(
                entry_id,
                password,
                AllowedActions::REVEAL,
                AuthorizationSource::MainWindow,
                Duration::from_secs(10),
                LeaseUse::SingleUse,
            ),
            None => self.application.issue_entry_lease(
                entry_id,
                AllowedActions::REVEAL,
                AuthorizationSource::MainWindow,
                Duration::from_secs(10),
                LeaseUse::SingleUse,
            ),
        }
        .map_err(DesktopHistoryRevealError::Lease)?;
        let result = self
            .application
            .open_history_secret_with_lease(grant.lease_id(), entry_id, history_id)
            .map_err(DesktopHistoryRevealError::Secret);
        let after = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(after) {
            drop(result);
            return Err(DesktopHistoryRevealError::InterruptedBySecurityEvent(after));
        }
        result
    }

    /// Generates one password locally with Windows CNG while the vault is authenticated.
    pub fn generate_password(
        &mut self,
        options: DesktopPasswordGenerationOptions,
    ) -> Result<SecretBytes, DesktopPasswordGenerationError> {
        let before = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(before) {
            return Err(DesktopPasswordGenerationError::InterruptedBySecurityEvent(
                before,
            ));
        }
        if !self.is_unlocked() {
            return Err(DesktopPasswordGenerationError::VaultLocked);
        }
        let result = generate_password_with_random(options, &mut WindowsCngRandomSource);
        let after = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(after) {
            drop(result);
            return Err(DesktopPasswordGenerationError::InterruptedBySecurityEvent(
                after,
            ));
        }
        result
    }

    /// Copies a backend-retained generated password with the vault's conditional-clear policy.
    pub fn copy_generated_password(
        &mut self,
        password: &SecretBytes,
    ) -> Result<ClipboardWriteReceipt, DesktopClipboardError> {
        let before = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(before) {
            return Err(DesktopClipboardError::InterruptedBySecurityEvent(before));
        }
        let clear_after = self.application.clipboard_clear_timeout().ok_or(
            DesktopClipboardError::Application(EntrySecretAccessError::VaultLocked),
        )?;
        validate_clipboard_clear_timeout(clear_after).map_err(DesktopClipboardError::Platform)?;
        let result = self
            .clipboard
            .write_secret(password, clear_after)
            .map_err(DesktopClipboardError::Platform);
        let after = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(after) {
            drop(result);
            return Err(DesktopClipboardError::InterruptedBySecurityEvent(after));
        }
        result
    }

    /// Authorizes `Copy`, decrypts only in the backend, and writes the current password directly
    /// to the Windows clipboard with conditional cleanup.
    ///
    /// The plaintext never enters a UI DTO. A security event arriving after clipboard publication
    /// requests immediate conditional clearing before this method returns an interruption.
    pub fn copy_entry_password_with_lease(
        &mut self,
        lease_id: LeaseId,
        entry_id: EntryId,
    ) -> Result<ClipboardWriteReceipt, DesktopClipboardError> {
        let before = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(before) {
            return Err(DesktopClipboardError::InterruptedBySecurityEvent(before));
        }
        let clear_after = self.application.clipboard_clear_timeout().ok_or(
            DesktopClipboardError::Application(EntrySecretAccessError::VaultLocked),
        )?;
        validate_clipboard_clear_timeout(clear_after).map_err(DesktopClipboardError::Platform)?;
        let secret = self
            .application
            .open_entry_secret_with_lease(lease_id, entry_id, AuthorizationAction::Copy)
            .map_err(DesktopClipboardError::Application)?;
        let result = self
            .clipboard
            .write_secret(secret.password(), clear_after)
            .map_err(DesktopClipboardError::Platform);
        drop(secret);
        let after = self.poll_security_events();
        if !self.security_monitor_healthy || security_event_invalidated_unlock(after) {
            drop(result);
            return Err(DesktopClipboardError::InterruptedBySecurityEvent(after));
        }
        result
    }

    /// Runs one deadline/ownership check for the event loop without exposing clipboard contents.
    pub fn poll_clipboard_cleanup(
        &mut self,
    ) -> Result<ConditionalClipboardClearOutcome, ConditionalClipboardError> {
        self.clipboard.clear_if_due()
    }

    /// Performs one security-event and clipboard-deadline maintenance tick.
    ///
    /// Clipboard contention is intentionally retried on a later tick; the security report remains
    /// observable so the UI can immediately remove every authenticated view after authority loss.
    #[must_use]
    pub fn poll_event_loop(&mut self) -> SecurityEventDrainReport {
        let report = self.poll_security_events();
        let _clipboard_result = self.clipboard.clear_if_due();
        report
    }

    /// Whether a successful password copy still awaits cleanup or change observation.
    #[must_use]
    pub fn clipboard_cleanup_pending(&self) -> bool {
        self.clipboard.has_pending_clear()
    }

    /// Revokes every lease and retained protected-entry DEK issued by one UI surface.
    ///
    /// The quick panel must call this when it loses focus or collapses back into the floating ball.
    #[must_use]
    pub fn revoke_authorization_source(&mut self, source: AuthorizationSource) -> usize {
        self.application.revoke_source(source)
    }

    /// Revokes every lease and retained protected-entry DEK for an entry after edit or deletion.
    #[must_use]
    pub fn revoke_entry_authorizations(&mut self, entry_id: EntryId) -> usize {
        self.application.revoke_entry(entry_id)
    }

    /// Prunes expired leases and retained protected-entry DEKs on a desktop event-loop tick.
    pub fn active_lease_count(&mut self) -> usize {
        self.application.active_lease_count()
    }

    /// Restarts the authenticated inactivity deadline after one accepted UI operation.
    ///
    /// Failure is closed: if an unlocked runtime cannot represent its authenticated timeout, the
    /// session is locked immediately.
    pub fn record_user_activity(&mut self) -> bool {
        let Ok(settings) = self.application.authenticated_settings() else {
            self.inactivity_deadline = None;
            return false;
        };
        let Some(deadline) = next_inactivity_deadline(Instant::now(), settings.auto_lock_seconds())
        else {
            let _lock_report = self.lock(LockReason::SecurityFailure);
            return false;
        };
        self.inactivity_deadline = Some(deadline);
        true
    }

    /// Locks the runtime once the authenticated inactivity deadline has elapsed.
    pub fn poll_inactivity_timeout(&mut self) -> Option<LockReport> {
        if !self.is_unlocked() {
            self.inactivity_deadline = None;
            return None;
        }
        match self.inactivity_deadline {
            Some(deadline) if inactivity_deadline_elapsed(deadline, Instant::now()) => {
                Some(self.lock(LockReason::InactivityTimeout))
            }
            Some(_) => None,
            None => Some(self.lock(LockReason::SecurityFailure)),
        }
    }

    /// Returns the state owned by the application session controller.
    #[must_use]
    pub const fn status(&self) -> SessionStatus {
        self.application.status()
    }

    /// Whether the unique authenticated application context is currently unlocked.
    #[must_use]
    pub const fn is_unlocked(&self) -> bool {
        matches!(self.application.status(), SessionStatus::Unlocked)
    }

    /// Applies all queued Windows lock/suspend/session events to the application session.
    ///
    /// The future desktop event loop must call this method on every wake/tick before handling UI
    /// reveal, copy, or edit commands.
    #[must_use]
    pub fn poll_security_events(&mut self) -> SecurityEventDrainReport {
        let report = self.security_events.drain_into(&mut self.application);
        if report.monitor_disconnected {
            self.security_monitor_healthy = false;
        }
        if security_event_invalidated_unlock(report) {
            self.authenticated_container = None;
            self.authenticated_target = None;
            self.inactivity_deadline = None;
            let _clear_result = self.clipboard.clear_now_if_owned();
        }
        report
    }

    /// Performs an explicit application lock through the same state machine.
    #[must_use]
    pub fn lock(&mut self, reason: LockReason) -> LockReport {
        let report = self.application.lock(reason);
        self.authenticated_container = None;
        self.authenticated_target = None;
        self.inactivity_deadline = None;
        let _clear_result = self.clipboard.clear_now_if_owned();
        report
    }

    /// Returns the last reason that requested a lock.
    #[must_use]
    pub const fn last_lock_reason(&self) -> Option<LockReason> {
        self.application.last_lock_reason()
    }
}

const fn security_event_invalidated_unlock(report: SecurityEventDrainReport) -> bool {
    report.applied_events != 0 || report.monitor_disconnected
}

fn unix_timestamp_millis() -> Option<u64> {
    let duration = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    let milliseconds = u64::try_from(duration.as_millis()).ok()?;
    if milliseconds == 0 {
        return None;
    }
    Some(milliseconds)
}

fn validity_deadline(now_unix_millis: u64, days: Option<u32>) -> Result<Option<u64>, ()> {
    let Some(days) = days else {
        return Ok(None);
    };
    if !(MIN_ENTRY_VALIDITY_DAYS..=MAX_ENTRY_VALIDITY_DAYS).contains(&days) {
        return Err(());
    }
    u64::from(days)
        .checked_mul(24 * 60 * 60 * 1_000)
        .and_then(|duration| now_unix_millis.checked_add(duration))
        .map(Some)
        .ok_or(())
}

fn next_inactivity_deadline(now: Instant, auto_lock_seconds: u32) -> Option<Instant> {
    now.checked_add(Duration::from_secs(u64::from(auto_lock_seconds)))
}

fn inactivity_deadline_elapsed(deadline: Instant, now: Instant) -> bool {
    now >= deadline
}

fn next_entry_id<R>(random: &mut R) -> Result<EntryId, DesktopEntryCreationError>
where
    R: CryptographicRandomSource,
{
    let mut bytes = [0_u8; 16];
    random
        .fill_bytes(&mut bytes)
        .map_err(|_| DesktopEntryCreationError::IdentifierGenerationFailed)?;
    let id = EntryId::from_bytes(bytes);
    if id.is_zero() {
        return Err(DesktopEntryCreationError::IdentifierGenerationFailed);
    }
    Ok(id)
}

fn next_audit_event_id<R>(
    random: &mut R,
    disallowed_entry_id: Option<EntryId>,
) -> Option<AuditEventId>
where
    R: CryptographicRandomSource,
{
    for _attempt in 0..8 {
        let mut bytes = [0_u8; 16];
        random.fill_bytes(&mut bytes).ok()?;
        let id = AuditEventId::from_bytes(bytes);
        if !id.is_zero()
            && disallowed_entry_id.is_none_or(|entry_id| id.into_bytes() != entry_id.into_bytes())
        {
            return Some(id);
        }
    }
    None
}

fn next_modification_ids<R>(
    random: &mut R,
    entry_id: EntryId,
) -> Result<(AuditEventId, HistoryId, AuditEventId), DesktopEntryModificationError>
where
    R: CryptographicRandomSource,
{
    for _attempt in 0..8 {
        let mut audit = [0_u8; 16];
        let mut history = [0_u8; 16];
        let mut prune_audit = [0_u8; 16];
        random
            .fill_bytes(&mut audit)
            .and_then(|()| random.fill_bytes(&mut history))
            .and_then(|()| random.fill_bytes(&mut prune_audit))
            .map_err(|_| DesktopEntryModificationError::IdentifierGenerationFailed)?;
        let ids = [audit, history, prune_audit, entry_id.into_bytes()];
        if ids[..3].iter().all(|id| id.iter().any(|byte| *byte != 0))
            && ids
                .iter()
                .enumerate()
                .all(|(index, id)| !ids[index + 1..].contains(id))
        {
            return Ok((
                AuditEventId::from_bytes(audit),
                HistoryId::from_bytes(history),
                AuditEventId::from_bytes(prune_audit),
            ));
        }
    }
    Err(DesktopEntryModificationError::IdentifierGenerationFailed)
}

fn persist_prepared_entry_update(
    target: &Path,
    expected_current_container: &[u8],
    candidate_container: &[u8],
) -> Result<(), VaultSaveTransactionError> {
    let _save_lock =
        acquire_vault_save_lock(target).map_err(VaultSaveTransactionError::Platform)?;
    let current_container =
        read_existing_container_for_update(target).map_err(VaultSaveTransactionError::Platform)?;
    if current_container != expected_current_container {
        return Err(VaultSaveTransactionError::RevisionConflict);
    }
    let recovery_path = recovery_path_for_vault(target)?;
    replace_encrypted_container_atomically(&recovery_path, &current_container, |candidate| {
        candidate == current_container
    })
    .map_err(VaultSaveTransactionError::RecoveryWrite)?;
    replace_encrypted_container_atomically(target, candidate_container, |candidate| {
        candidate == candidate_container
    })
    .map_err(VaultSaveTransactionError::TargetWrite)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    use mmp_app::{
        AuthenticatedVaultViewError, AuthorizationError, AuthorizationPolicy, EntryLeaseError,
        EntrySecretAccessError, LeaseIssueError, VaultUnlockError,
    };
    use mmp_crypto::{KDF_MIN_ITERATIONS, KDF_MIN_MEMORY_KIB, KdfParameters, SecretBytes};
    use mmp_domain::{
        AllowedActions, AuditEventId, AuthorizationAction, AuthorizationSource,
        CryptographicRandomError, CryptographicRandomSource, EntryId, LeaseUse, LockReason,
        SessionStatus,
    };
    use mmp_platform_windows::AtomicFileError;
    use mmp_vault::{
        AuditEventTypeV1, EntryMetadataV1, EntrySecretV1, NewEntryProtectionV1,
        PasswordHistoryPolicyV1, VaultPayloadV1, create_structured_vault_v1,
        open_structured_vault_v1, prepare_create_entry_v1, replace_structured_vault_payload_v1,
    };

    use super::{
        DesktopEntryLeaseError, DesktopEntrySecretError, DesktopEntryUpdate, DesktopNewEntry,
        DesktopPasswordGenerationError, DesktopPasswordGenerationOptions,
        DesktopSecondaryChallengeError, DesktopSecurityRuntime, DesktopSettingsUpdate,
        DesktopUnlockError, DesktopVaultCreationError, DesktopVaultViewError,
        ExpectedVaultRevision, PictureGestureEncodingError, RecoveryInspectionError,
        RecoveryRevisionRelation, ThemeModeV1, VaultSaveStage, VaultSaveTransactionError,
        create_new_vault_v1_at_path_with, encode_picture_gesture, generate_password_with_random,
        inactivity_deadline_elapsed, inspect_recovery_v1, next_inactivity_deadline,
        persist_new_vault_v1_atomically, persist_next_vault_revision_with_recovery,
        persist_next_vault_revision_with_recovery_and_hook, preferred_picture_unlock_image_path,
        recovery_path_for_vault, restore_confirmed_recovery_v1, validity_deadline,
    };

    struct SyntheticRandom(u8);

    impl CryptographicRandomSource for SyntheticRandom {
        fn fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), CryptographicRandomError> {
            destination.fill(self.0);
            self.0 = self.0.wrapping_add(1);
            Ok(())
        }
    }

    fn minimum_parameters() -> KdfParameters {
        KdfParameters::new(KDF_MIN_MEMORY_KIB, KDF_MIN_ITERATIONS, 1)
            .unwrap_or_else(|error| panic!("test KDF parameters rejected: {error:?}"))
    }

    #[test]
    fn inactivity_deadline_uses_a_monotonic_inclusive_boundary() {
        let start = Instant::now();
        let deadline = next_inactivity_deadline(start, 30)
            .unwrap_or_else(|| panic!("bounded inactivity deadline overflowed"));
        let before = start
            .checked_add(Duration::from_secs(29))
            .unwrap_or_else(|| panic!("bounded pre-deadline overflowed"));
        assert!(!inactivity_deadline_elapsed(deadline, before));
        assert!(inactivity_deadline_elapsed(deadline, deadline));
    }

    #[test]
    fn validity_deadline_is_optional_bounded_and_overflow_safe() {
        assert_eq!(validity_deadline(1_000, None), Ok(None));
        assert_eq!(validity_deadline(1_000, Some(1)), Ok(Some(86_401_000)));
        assert!(validity_deadline(1_000, Some(0)).is_err());
        assert!(validity_deadline(1_000, Some(3_651)).is_err());
        assert!(validity_deadline(u64::MAX, Some(1)).is_err());
    }

    #[test]
    fn generated_password_obeys_requested_rules_and_length_bounds() {
        let password = generate_password_with_random(
            DesktopPasswordGenerationOptions::new(20, true, true, true),
            &mut SyntheticRandom(0),
        )
        .unwrap_or_else(|error| panic!("password generation failed: {error:?}"));
        let password = password.expose_secret();
        assert_eq!(password.len(), 20);
        assert!(password[0].is_ascii_alphabetic());
        assert!(password.iter().any(u8::is_ascii_alphabetic));
        assert!(password.iter().any(u8::is_ascii_digit));
        assert!(password.iter().any(|value| !value.is_ascii_alphanumeric()));
        assert!(matches!(
            generate_password_with_random(
                DesktopPasswordGenerationOptions::new(7, true, true, true),
                &mut SyntheticRandom(0),
            ),
            Err(DesktopPasswordGenerationError::InvalidLength)
        ));
    }

    #[test]
    fn picture_gesture_encoding_is_ordered_bounded_and_region_stable() {
        let first = encode_picture_gesture(&[
            (0.10, 0.10),
            (0.20, 0.20),
            (0.30, 0.30),
            (0.40, 0.40),
            (0.50, 0.50),
            (0.60, 0.60),
        ])
        .unwrap_or_else(|error| panic!("valid gesture rejected: {error:?}"));
        let same_regions = encode_picture_gesture(&[
            (0.101, 0.101),
            (0.201, 0.201),
            (0.301, 0.301),
            (0.401, 0.401),
            (0.501, 0.501),
            (0.601, 0.601),
        ])
        .unwrap_or_else(|error| panic!("same-region gesture rejected: {error:?}"));
        let reordered = encode_picture_gesture(&[
            (0.20, 0.20),
            (0.10, 0.10),
            (0.30, 0.30),
            (0.40, 0.40),
            (0.50, 0.50),
            (0.60, 0.60),
        ])
        .unwrap_or_else(|error| panic!("reordered gesture rejected: {error:?}"));

        assert_eq!(first.expose_secret(), same_regions.expose_secret());
        assert_ne!(first.expose_secret(), reordered.expose_secret());
        assert_eq!(
            encode_picture_gesture(&[(0.1, 0.1); 5])
                .err()
                .unwrap_or(PictureGestureEncodingError::InvalidCoordinate),
            PictureGestureEncodingError::TooShort
        );
        assert_eq!(
            encode_picture_gesture(&[(1.0, 0.1); 6])
                .err()
                .unwrap_or(PictureGestureEncodingError::TooShort),
            PictureGestureEncodingError::InvalidCoordinate
        );
    }

    #[test]
    fn picture_image_path_keeps_a_decoder_friendly_extension() {
        let target = Path::new(r"C:\CipherNest\vault.mmpv");
        let digest = [0xab; 32];
        let png = preferred_picture_unlock_image_path(target, digest, b"\x89PNG\r\n\x1a\ncontent")
            .unwrap_or_else(|| panic!("PNG path was not produced"));
        let jpeg = preferred_picture_unlock_image_path(target, digest, &[0xff, 0xd8, 0xff, 1])
            .unwrap_or_else(|| panic!("JPEG path was not produced"));
        assert_eq!(
            png.extension().and_then(|value| value.to_str()),
            Some("png")
        );
        assert_eq!(
            jpeg.extension().and_then(|value| value.to_str()),
            Some("jpg")
        );
        assert!(preferred_picture_unlock_image_path(target, digest, b"GIF89a").is_none());
    }

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn create() -> Self {
            let root = std::env::temp_dir();
            for serial in 0..128_u16 {
                let path = root.join(format!(
                    "mmp-desktop-vault-test-{}-{serial}",
                    std::process::id()
                ));
                match std::fs::create_dir(&path) {
                    Ok(()) => return Self(path),
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(error) => panic!("test directory creation failed: {error:?}"),
                }
            }
            panic!("could not allocate a unique test directory")
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let Ok(resolved_root) = std::env::temp_dir().canonicalize() else {
                return;
            };
            let Ok(resolved_target) = self.0.canonicalize() else {
                return;
            };
            if resolved_target.parent() == Some(resolved_root.as_path())
                && resolved_target.file_name().is_some_and(|name| {
                    name.to_string_lossy()
                        .starts_with("mmp-desktop-vault-test-")
                })
            {
                let _ = std::fs::remove_dir_all(&resolved_target);
            }
        }
    }

    #[test]
    fn initial_vault_creation_enforces_password_policy_and_never_overwrites() {
        let directory = TestDirectory::create();
        let target = directory.path().join("created.mmpv");
        let short = SecretBytes::from_utf8("too short".to_owned());
        assert!(matches!(
            create_new_vault_v1_at_path_with(
                &target,
                &short,
                minimum_parameters(),
                &mut SyntheticRandom(0x10),
            ),
            Err(DesktopVaultCreationError::MasterPasswordTooShort)
        ));
        assert!(!target.exists());

        let password = SecretBytes::from_utf8("public synthetic master".to_owned());
        let report = create_new_vault_v1_at_path_with(
            &target,
            &password,
            minimum_parameters(),
            &mut SyntheticRandom(0x20),
        )
        .unwrap_or_else(|error| panic!("initial vault creation failed: {error:?}"));
        assert!(!report.replaced_existing);
        let stored = std::fs::read(&target)
            .unwrap_or_else(|error| panic!("created vault read failed: {error:?}"));
        let opened = open_structured_vault_v1(&stored, &password)
            .unwrap_or_else(|error| panic!("created vault open failed: {error:?}"));
        assert_eq!(opened.opened_vault().revision(), 1);
        assert!(opened.payload().entries().is_empty());

        assert!(matches!(
            create_new_vault_v1_at_path_with(
                &target,
                &password,
                minimum_parameters(),
                &mut SyntheticRandom(0x30),
            ),
            Err(DesktopVaultCreationError::Platform(
                AtomicFileError::TargetAlreadyExists
            ))
        ));
        assert_eq!(
            std::fs::read(&target)
                .unwrap_or_else(|error| panic!("existing vault read failed: {error:?}")),
            stored
        );
    }

    #[test]
    fn desktop_persistence_authenticates_real_vault_before_replacement() {
        let directory = TestDirectory::create();
        let target = directory.path().join("synthetic.mmpvault");
        let password = SecretBytes::from_utf8("public synthetic password".to_owned());
        let payload = VaultPayloadV1::new(Vec::new())
            .unwrap_or_else(|error| panic!("payload fixture invalid: {error:?}"));
        let parameters = KdfParameters::new(KDF_MIN_MEMORY_KIB, KDF_MIN_ITERATIONS, 1)
            .unwrap_or_else(|error| panic!("test KDF parameters rejected: {error:?}"));
        let container =
            create_structured_vault_v1(&password, &payload, parameters, &mut SyntheticRandom(0x20))
                .unwrap_or_else(|error| panic!("vault fixture creation failed: {error:?}"));

        persist_new_vault_v1_atomically(&target, &container, &password)
            .unwrap_or_else(|error| panic!("authenticated persistence failed: {error:?}"));
        assert_eq!(
            std::fs::read(&target)
                .unwrap_or_else(|error| panic!("saved vault read failed: {error:?}")),
            container
        );

        let overwrite_rejected = persist_new_vault_v1_atomically(&target, &container, &password);
        assert!(matches!(
            overwrite_rejected,
            Err(AtomicFileError::TargetAlreadyExists)
        ));

        let rejected_target = directory.path().join("rejected.mmpvault");
        let rejected = persist_new_vault_v1_atomically(&rejected_target, b"not a vault", &password);
        assert!(matches!(
            rejected,
            Err(AtomicFileError::InputAuthenticationFailed)
        ));
        assert_eq!(
            std::fs::read(&target)
                .unwrap_or_else(|error| panic!("current vault read failed: {error:?}")),
            container
        );
    }

    #[test]
    fn next_revision_transaction_retains_recovery_and_rejects_stale_writer() {
        let directory = TestDirectory::create();
        let target = directory.path().join("synthetic.mmpvault");
        let password = SecretBytes::from_utf8("public synthetic password".to_owned());
        let payload = VaultPayloadV1::new(Vec::new())
            .unwrap_or_else(|error| panic!("payload fixture invalid: {error:?}"));
        let parameters = KdfParameters::new(KDF_MIN_MEMORY_KIB, KDF_MIN_ITERATIONS, 1)
            .unwrap_or_else(|error| panic!("test KDF parameters rejected: {error:?}"));
        let initial =
            create_structured_vault_v1(&password, &payload, parameters, &mut SyntheticRandom(0x30))
                .unwrap_or_else(|error| panic!("initial vault creation failed: {error:?}"));
        if let Err(error) = std::fs::write(&target, &initial) {
            panic!("initial vault fixture write failed: {error:?}");
        }
        let opened_initial = open_structured_vault_v1(&initial, &password)
            .unwrap_or_else(|error| panic!("initial vault open failed: {error:?}"));
        let expected = ExpectedVaultRevision::from_opened(&opened_initial);
        let candidate = replace_structured_vault_payload_v1(
            &initial,
            &password,
            &payload,
            &mut SyntheticRandom(0x50),
        )
        .unwrap_or_else(|error| panic!("candidate vault creation failed: {error:?}"));

        let interrupted = persist_next_vault_revision_with_recovery_and_hook(
            &target,
            &candidate,
            &password,
            &password,
            expected,
            |stage| {
                assert_eq!(stage, VaultSaveStage::RecoveryCommitted);
                Err(VaultSaveTransactionError::FaultInjected)
            },
        );
        assert!(matches!(
            interrupted,
            Err(VaultSaveTransactionError::FaultInjected)
        ));
        assert_eq!(
            std::fs::read(&target)
                .unwrap_or_else(|error| panic!("interrupted current read failed: {error:?}")),
            initial
        );
        let recovery_path = recovery_path_for_vault(&target)
            .unwrap_or_else(|error| panic!("recovery path failed: {error:?}"));
        assert_eq!(
            std::fs::read(&recovery_path)
                .unwrap_or_else(|error| panic!("interrupted recovery read failed: {error:?}")),
            initial
        );

        let report = persist_next_vault_revision_with_recovery(
            &target, &candidate, &password, &password, expected,
        )
        .unwrap_or_else(|error| panic!("revision transaction failed: {error:?}"));
        assert_eq!(report.recovery_revision, 1);
        assert_eq!(report.committed_revision, 2);
        let current_bytes = std::fs::read(&target)
            .unwrap_or_else(|error| panic!("current vault read failed: {error:?}"));
        let current = open_structured_vault_v1(&current_bytes, &password)
            .unwrap_or_else(|error| panic!("current vault open failed: {error:?}"));
        assert_eq!(current.opened_vault().revision(), 2);
        let recovery_bytes = std::fs::read(&recovery_path)
            .unwrap_or_else(|error| panic!("recovery vault read failed: {error:?}"));
        let recovery = open_structured_vault_v1(&recovery_bytes, &password)
            .unwrap_or_else(|error| panic!("recovery vault open failed: {error:?}"));
        assert_eq!(recovery.opened_vault().revision(), 1);

        assert!(matches!(
            persist_next_vault_revision_with_recovery(
                &target, &candidate, &password, &password, expected,
            ),
            Err(VaultSaveTransactionError::RevisionConflict)
        ));
        assert_eq!(
            std::fs::read(&target)
                .unwrap_or_else(|error| panic!("current vault reread failed: {error:?}")),
            current_bytes
        );

        let wrong_recovery_password = SecretBytes::from_utf8("wrong synthetic password".to_owned());
        assert!(matches!(
            inspect_recovery_v1(&target, &password, &wrong_recovery_password),
            Err(RecoveryInspectionError::RecoveryAuthentication(_))
        ));
        let inspection = inspect_recovery_v1(&target, &password, &password)
            .unwrap_or_else(|error| panic!("recovery inspection failed: {error:?}"));
        assert_eq!(inspection.current_revision(), 2);
        assert_eq!(inspection.recovery_revision(), 1);
        assert_eq!(
            inspection.revision_relation(),
            RecoveryRevisionRelation::Older
        );
        assert_eq!(inspection.current_entry_count(), 0);
        assert_eq!(inspection.recovery_entry_count(), 0);
        let restore_report = restore_confirmed_recovery_v1(
            inspection.confirm(),
            &password,
            &password,
            1_700_000_000_501,
            AuditEventId::from_u128(501),
            &mut SyntheticRandom(0x60),
        )
        .unwrap_or_else(|error| panic!("confirmed recovery restore failed: {error:?}"));
        assert_eq!(restore_report.selected_recovery_revision, 1);
        assert_eq!(restore_report.persistence.recovery_revision, 2);
        assert_eq!(restore_report.persistence.committed_revision, 3);
        let restored_bytes = std::fs::read(&target)
            .unwrap_or_else(|error| panic!("restored current read failed: {error:?}"));
        let restored = open_structured_vault_v1(&restored_bytes, &password)
            .unwrap_or_else(|error| panic!("restored current did not open: {error:?}"));
        assert_eq!(restored.opened_vault().revision(), 3);
        assert_eq!(restored.payload().audit_events().len(), 1);
        assert_eq!(
            restored.payload().audit_events()[0].event_type(),
            AuditEventTypeV1::RecoveryRestored
        );
        let post_restore_recovery = std::fs::read(&recovery_path)
            .unwrap_or_else(|error| panic!("post-restore recovery read failed: {error:?}"));
        let post_restore_recovery = open_structured_vault_v1(&post_restore_recovery, &password)
            .unwrap_or_else(|error| panic!("post-restore recovery did not open: {error:?}"));
        assert_eq!(post_restore_recovery.opened_vault().revision(), 2);
    }

    #[test]
    #[ignore = "requires an interactive Windows session with WTS services"]
    fn native_runtime_starts_locked_and_uses_single_lock_state() {
        let directory = TestDirectory::create();
        let target = directory.path().join("runtime-unlock.mmpv");
        let password = SecretBytes::from_utf8("public synthetic runtime master".to_owned());
        let payload = VaultPayloadV1::new(Vec::new())
            .unwrap_or_else(|error| panic!("runtime test payload rejected: {error:?}"));
        let initial = create_structured_vault_v1(
            &password,
            &payload,
            minimum_parameters(),
            &mut SyntheticRandom(0x71),
        )
        .unwrap_or_else(|error| panic!("runtime test vault creation failed: {error:?}"));
        let secondary = SecretBytes::from_utf8("public synthetic runtime secondary".to_owned());
        let metadata = EntryMetadataV1::new(
            "protected runtime entry".to_owned(),
            String::new(),
            String::new(),
            String::new(),
            Vec::new(),
        )
        .unwrap_or_else(|error| panic!("runtime metadata rejected: {error:?}"));
        let secret = EntrySecretV1::new(
            SecretBytes::from_utf8("public synthetic runtime password".to_owned()),
            None,
        )
        .unwrap_or_else(|error| panic!("runtime secret rejected: {error:?}"));
        let container = prepare_create_entry_v1(
            &initial,
            &password,
            EntryId::from_u128(801),
            1_700_000_000_801,
            metadata,
            secret,
            NewEntryProtectionV1::SecondaryPassword {
                hint: "public runtime hint".to_owned(),
                kdf_parameters: minimum_parameters(),
                secondary_password: SecretBytes::from_utf8(
                    "public synthetic runtime secondary".to_owned(),
                ),
            },
            AuditEventId::from_u128(801),
            &mut SyntheticRandom(0x72),
        )
        .unwrap_or_else(|error| panic!("runtime protected entry failed: {error:?}"));
        persist_new_vault_v1_atomically(&target, &container, &password)
            .unwrap_or_else(|error| panic!("runtime test vault persistence failed: {error:?}"));

        let mut runtime = match DesktopSecurityRuntime::start(AuthorizationPolicy::default()) {
            Ok(runtime) => runtime,
            Err(error) => panic!("desktop security runtime failed to start: {error:?}"),
        };

        assert_eq!(runtime.status(), SessionStatus::Locked);
        let wrong = SecretBytes::from_utf8("wrong synthetic runtime master".to_owned());
        assert!(matches!(
            runtime.unlock_from_path(&target, &wrong),
            Err(DesktopUnlockError::Application(
                VaultUnlockError::Authentication(_)
            ))
        ));
        assert_eq!(runtime.status(), SessionStatus::Locked);
        let report = runtime
            .unlock_from_path(&target, &password)
            .unwrap_or_else(|error| panic!("desktop runtime unlock failed: {error:?}"));
        assert_eq!(report.summary().revision(), 2);
        assert_eq!(report.summary().entry_count(), 1);
        assert_eq!(runtime.status(), SessionStatus::Unlocked);
        let summaries = runtime
            .authenticated_entry_summaries()
            .unwrap_or_else(|error| panic!("desktop authenticated view failed: {error:?}"));
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].name(), "protected runtime entry");
        assert!(summaries[0].secondary_password_protected());
        let challenge = runtime
            .secondary_password_challenge(EntryId::from_u128(801))
            .unwrap_or_else(|error| panic!("desktop secondary challenge failed: {error:?}"));
        assert_eq!(challenge.name(), "protected runtime entry");
        assert_eq!(challenge.hint(), "public runtime hint");
        assert!(matches!(
            runtime.secondary_password_challenge(EntryId::from_u128(999)),
            Err(DesktopSecondaryChallengeError::Application(
                mmp_app::SecondaryPasswordChallengeError::EntryNotFound
            ))
        ));
        let creation = runtime
            .create_entry(
                &target,
                DesktopNewEntry::new(
                    "new runtime entry".to_owned(),
                    "new-runtime-user".to_owned(),
                    SecretBytes::from_utf8("public new runtime password".to_owned()),
                    None,
                ),
            )
            .unwrap_or_else(|error| panic!("desktop entry creation failed: {error:?}"));
        assert_eq!(creation.summary().revision(), 3);
        assert_eq!(creation.summary().entry_count(), 2);
        let current_after_creation = std::fs::read(&target)
            .unwrap_or_else(|error| panic!("created current read failed: {error:?}"));
        let current_after_creation = open_structured_vault_v1(&current_after_creation, &password)
            .unwrap_or_else(|error| panic!("created current open failed: {error:?}"));
        assert_eq!(current_after_creation.opened_vault().revision(), 3);
        assert_eq!(current_after_creation.payload().entries().len(), 2);
        let recovery_path = recovery_path_for_vault(&target)
            .unwrap_or_else(|error| panic!("runtime recovery path failed: {error:?}"));
        let recovery_after_creation = std::fs::read(&recovery_path)
            .unwrap_or_else(|error| panic!("runtime recovery read failed: {error:?}"));
        let recovery_after_creation = open_structured_vault_v1(&recovery_after_creation, &password)
            .unwrap_or_else(|error| panic!("runtime recovery open failed: {error:?}"));
        assert_eq!(recovery_after_creation.opened_vault().revision(), 2);
        assert_eq!(recovery_after_creation.payload().entries().len(), 1);
        let summaries = runtime
            .search_entry_summaries("NEW RUNTIME")
            .unwrap_or_else(|error| panic!("desktop entry search failed: {error:?}"));
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].name(), "new runtime entry");
        let disposable_entry_id = summaries[0].entry_id();
        let modification = runtime
            .modify_entry(
                &target,
                DesktopEntryUpdate::new(
                    disposable_entry_id,
                    "modified runtime entry".to_owned(),
                    "modified-runtime-user".to_owned(),
                    Some(SecretBytes::from_utf8(
                        "public modified runtime password".to_owned(),
                    )),
                    None,
                ),
            )
            .unwrap_or_else(|error| panic!("desktop entry modification failed: {error:?}"));
        assert_eq!(modification.summary().revision(), 4);
        assert_eq!(modification.summary().entry_count(), 2);
        let summaries = runtime
            .search_entry_summaries("MODIFIED RUNTIME")
            .unwrap_or_else(|error| panic!("modified entry search failed: {error:?}"));
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].username(), "modified-runtime-user");
        let settings_change = runtime
            .change_settings(
                &target,
                DesktopSettingsUpdate::new(
                    ThemeModeV1::Dark,
                    [0x79, 0x6c, 0xf2],
                    900,
                    false,
                    false,
                    true,
                ),
            )
            .unwrap_or_else(|error| panic!("desktop settings change failed: {error:?}"));
        assert_eq!(settings_change.summary().revision(), 5);
        let settings = runtime
            .authenticated_settings()
            .unwrap_or_else(|error| panic!("desktop authenticated settings failed: {error:?}"));
        assert_eq!(settings.theme(), ThemeModeV1::Dark);
        assert_eq!(settings.accent_rgb(), [0x79, 0x6c, 0xf2]);
        assert!(!settings.floating_ball_enabled());
        assert!(!settings.motion_effects_enabled());
        assert_eq!(settings.auto_lock_seconds(), 900);
        assert_eq!(settings.clipboard_clear_seconds(), 20);
        assert_eq!(
            settings.history_policy(),
            PasswordHistoryPolicyV1::enabled(10, 365)
                .unwrap_or_else(|error| panic!("history policy rejected: {error:?}"))
        );
        let deletion = runtime
            .delete_entry(&target, disposable_entry_id, "modified runtime entry", None)
            .unwrap_or_else(|error| panic!("desktop entry deletion failed: {error:?}"));
        assert_eq!(deletion.summary().revision(), 6);
        assert_eq!(deletion.summary().entry_count(), 1);
        assert!(
            runtime
                .search_entry_summaries("MODIFIED RUNTIME")
                .unwrap_or_else(|error| panic!("deleted entry search failed: {error:?}"))
                .is_empty()
        );
        let current_after_deletion = std::fs::read(&target)
            .unwrap_or_else(|error| panic!("deleted current read failed: {error:?}"));
        let current_after_deletion = open_structured_vault_v1(&current_after_deletion, &password)
            .unwrap_or_else(|error| panic!("deleted current open failed: {error:?}"));
        assert_eq!(current_after_deletion.opened_vault().revision(), 6);
        assert_eq!(current_after_deletion.payload().entries().len(), 1);
        assert!(
            current_after_deletion
                .payload()
                .entries()
                .iter()
                .all(|entry| entry.entry_id() != disposable_entry_id)
        );
        let recovery_after_deletion = std::fs::read(&recovery_path)
            .unwrap_or_else(|error| panic!("deletion recovery read failed: {error:?}"));
        let recovery_after_deletion = open_structured_vault_v1(&recovery_after_deletion, &password)
            .unwrap_or_else(|error| panic!("deletion recovery open failed: {error:?}"));
        assert_eq!(recovery_after_deletion.opened_vault().revision(), 5);
        assert_eq!(recovery_after_deletion.payload().entries().len(), 2);
        assert!(matches!(
            runtime.issue_entry_lease(
                EntryId::from_u128(801),
                AllowedActions::REVEAL,
                AuthorizationSource::MainWindow,
                core::time::Duration::from_secs(30),
                LeaseUse::Reusable,
            ),
            Err(DesktopEntryLeaseError::Application(EntryLeaseError::Lease(
                LeaseIssueError::SecondaryVerificationRequired
            )))
        ));
        let wrong_secondary =
            SecretBytes::from_utf8("wrong synthetic runtime secondary".to_owned());
        assert!(matches!(
            runtime.issue_secondary_authenticated_entry_lease(
                EntryId::from_u128(801),
                &wrong_secondary,
                AllowedActions::REVEAL,
                AuthorizationSource::MainWindow,
                core::time::Duration::from_secs(30),
                LeaseUse::Reusable,
            ),
            Err(DesktopEntryLeaseError::Application(
                EntryLeaseError::SecondaryAuthentication(_)
            ))
        ));
        let grant = runtime
            .issue_secondary_authenticated_entry_lease(
                EntryId::from_u128(801),
                &secondary,
                AllowedActions::REVEAL,
                AuthorizationSource::QuickPanel,
                core::time::Duration::from_secs(30),
                LeaseUse::Reusable,
            )
            .unwrap_or_else(|error| panic!("runtime protected lease failed: {error:?}"));
        let revealed = runtime
            .open_entry_secret_with_lease(
                grant.lease_id(),
                EntryId::from_u128(801),
                AuthorizationAction::Reveal,
            )
            .unwrap_or_else(|error| panic!("runtime protected reveal failed: {error:?}"));
        assert_eq!(
            revealed.password().expose_secret(),
            b"public synthetic runtime password"
        );
        drop(revealed);
        assert_eq!(
            runtime.revoke_authorization_source(AuthorizationSource::QuickPanel),
            1
        );
        assert_eq!(runtime.active_lease_count(), 0);
        assert!(matches!(
            runtime.open_entry_secret_with_lease(
                grant.lease_id(),
                EntryId::from_u128(801),
                AuthorizationAction::Reveal,
            ),
            Err(DesktopEntrySecretError::Application(
                EntrySecretAccessError::Authorization(AuthorizationError::UnknownLease)
            ))
        ));
        let grant = runtime
            .issue_secondary_authenticated_entry_lease(
                EntryId::from_u128(801),
                &secondary,
                AllowedActions::REVEAL,
                AuthorizationSource::MainWindow,
                core::time::Duration::from_secs(30),
                LeaseUse::Reusable,
            )
            .unwrap_or_else(|error| panic!("runtime post-revocation lease failed: {error:?}"));
        let inspection = runtime
            .inspect_recovery(&target, &password, &password)
            .unwrap_or_else(|error| panic!("runtime recovery inspection failed: {error:?}"));
        assert_eq!(inspection.current_revision(), 6);
        assert_eq!(inspection.recovery_revision(), 5);
        assert_eq!(inspection.current_entry_count(), 1);
        assert_eq!(inspection.recovery_entry_count(), 2);
        let restored = runtime
            .restore_recovery(inspection, &password, &password)
            .unwrap_or_else(|error| panic!("runtime recovery restore failed: {error:?}"));
        assert_eq!(restored.selected_recovery_revision, 5);
        assert_eq!(restored.persistence.recovery_revision, 6);
        assert_eq!(restored.persistence.committed_revision, 7);
        assert_eq!(runtime.status(), SessionStatus::Locked);
        assert!(matches!(
            runtime.open_entry_secret_with_lease(
                grant.lease_id(),
                EntryId::from_u128(801),
                AuthorizationAction::Reveal,
            ),
            Err(DesktopEntrySecretError::Application(
                EntrySecretAccessError::VaultLocked
            ))
        ));
        assert_eq!(runtime.last_lock_reason(), Some(LockReason::Explicit));
        let restored_current = std::fs::read(&target)
            .unwrap_or_else(|error| panic!("runtime restored current read failed: {error:?}"));
        let restored_current = open_structured_vault_v1(&restored_current, &password)
            .unwrap_or_else(|error| panic!("runtime restored current open failed: {error:?}"));
        assert_eq!(restored_current.opened_vault().revision(), 7);
        assert_eq!(restored_current.payload().entries().len(), 2);
        let restored_recovery = std::fs::read(&recovery_path)
            .unwrap_or_else(|error| panic!("runtime restored recovery read failed: {error:?}"));
        let restored_recovery = open_structured_vault_v1(&restored_recovery, &password)
            .unwrap_or_else(|error| panic!("runtime restored recovery open failed: {error:?}"));
        assert_eq!(restored_recovery.opened_vault().revision(), 6);
        assert_eq!(restored_recovery.payload().entries().len(), 1);
        assert!(matches!(
            runtime.search_entry_summaries("runtime"),
            Err(DesktopVaultViewError::Application(
                AuthenticatedVaultViewError::VaultLocked
            ))
        ));
        runtime
            .unlock_from_path(&target, &password)
            .unwrap_or_else(|error| panic!("post-recovery unlock failed: {error:?}"));
        let new_password = SecretBytes::from_utf8("public synthetic replacement master".to_owned());
        let password_change = runtime
            .change_master_password(&target, &password, &new_password)
            .unwrap_or_else(|error| panic!("desktop master password change failed: {error:?}"));
        assert_eq!(password_change.recovery_revision(), 7);
        assert_eq!(password_change.committed_revision(), 8);
        assert_eq!(runtime.status(), SessionStatus::Locked);
        assert!(matches!(
            runtime.unlock_from_path(&target, &password),
            Err(DesktopUnlockError::Application(
                VaultUnlockError::Authentication(_)
            ))
        ));
        let changed_unlock = runtime
            .unlock_from_path(&target, &new_password)
            .unwrap_or_else(|error| panic!("new master password unlock failed: {error:?}"));
        assert_eq!(changed_unlock.summary().revision(), 8);
        let changed_current = std::fs::read(&target)
            .unwrap_or_else(|error| panic!("changed current read failed: {error:?}"));
        assert!(open_structured_vault_v1(&changed_current, &password).is_err());
        let changed_current = open_structured_vault_v1(&changed_current, &new_password)
            .unwrap_or_else(|error| panic!("changed current did not open: {error:?}"));
        assert_eq!(changed_current.opened_vault().revision(), 8);
        assert_eq!(
            changed_current
                .payload()
                .audit_events()
                .last()
                .map(mmp_vault::AuditEventV1::event_type),
            Some(AuditEventTypeV1::MasterPasswordChanged)
        );
        let password_change_recovery = std::fs::read(&recovery_path)
            .unwrap_or_else(|error| panic!("password-change recovery read failed: {error:?}"));
        assert!(open_structured_vault_v1(&password_change_recovery, &new_password).is_err());
        let password_change_recovery =
            open_structured_vault_v1(&password_change_recovery, &password)
                .unwrap_or_else(|error| panic!("password-change recovery did not open: {error:?}"));
        assert_eq!(password_change_recovery.opened_vault().revision(), 7);
        runtime.inactivity_deadline = Some(Instant::now());
        let timeout_report = runtime
            .poll_inactivity_timeout()
            .unwrap_or_else(|| panic!("elapsed inactivity deadline did not lock"));
        assert!(timeout_report.changed);
        assert_eq!(timeout_report.reason, LockReason::InactivityTimeout);
        assert_eq!(runtime.status(), SessionStatus::Locked);
        let _security_events = runtime.poll_security_events();
    }
}
