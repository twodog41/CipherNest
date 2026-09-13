//! UI-independent session and authorization core for CipherNest.
//!
//! The application service is the only production path that can turn an authenticated vault open
//! into an unlocked session. It retains no master password and contains no UI, clipboard, storage,
//! or networking implementation.

#![forbid(unsafe_code)]

mod session;
mod unlock;

pub use mmp_domain::{OpaqueIdGenerationError, OpaqueIdSource, SecurityEventLockTarget};
pub use session::{
    AuthorizationError, AuthorizationPolicy, EntryAuthorizationTarget, LeaseGrant, LeaseIssueError,
    LeaseRequest, LockReport, MonotonicClock, SessionTransitionError, SystemMonotonicClock,
    VaultSession,
};
pub use unlock::{
    AuthenticatedAuditEventSummary, AuthenticatedEntrySummary, AuthenticatedHistorySummary,
    AuthenticatedVaultViewError, AuthorizedEntrySecret, EntryCreationCommitError,
    EntryCreationPreparationError, EntryDeletionCommitError, EntryDeletionPreparationError,
    EntryLeaseError, EntryModificationCommitError, EntryModificationPreparationError,
    EntrySecretAccessError, PreparedEntryCreationV1, PreparedEntryDeletionV1,
    PreparedEntryModificationV1, PreparedSettingsChangeV1, SecondaryPasswordChallenge,
    SecondaryPasswordChallengeError, SettingsChangeCommitError, SettingsChangePreparationError,
    UnlockReport, UnlockedVaultSummary, VaultApplicationService, VaultUnlockError,
};
