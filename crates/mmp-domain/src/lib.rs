//! Security-neutral identifiers and policy types shared by the CipherNest core.

#![forbid(unsafe_code)]

use core::time::Duration;

macro_rules! opaque_id {
    ($name:ident, $description:literal) => {
        #[doc = $description]
        #[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
        pub struct $name([u8; 16]);

        impl $name {
            /// Creates an identifier from bytes supplied by an approved ID source.
            #[must_use]
            pub const fn from_bytes(bytes: [u8; 16]) -> Self {
                Self(bytes)
            }

            /// Creates a deterministic identifier for fixtures and import adapters.
            #[must_use]
            pub const fn from_u128(value: u128) -> Self {
                Self(value.to_be_bytes())
            }

            /// Returns whether every byte is zero.
            #[must_use]
            pub fn is_zero(self) -> bool {
                self.0.iter().all(|byte| *byte == 0)
            }

            /// Returns the byte representation without formatting it into logs.
            #[must_use]
            pub const fn into_bytes(self) -> [u8; 16] {
                self.0
            }
        }
    };
}

opaque_id!(EntryId, "Opaque identifier of a password entry.");
opaque_id!(
    HistoryId,
    "Opaque identifier of an encrypted password-history snapshot."
);
opaque_id!(
    AuditEventId,
    "Opaque identifier of a password-free audit event."
);
opaque_id!(VaultId, "Opaque identifier of an encrypted vault.");
opaque_id!(
    LeaseId,
    "Unpredictable identifier of an authorization lease."
);
opaque_id!(
    SessionId,
    "Unpredictable identifier of an unlocked vault session."
);

/// Failure reported by an operating-system-backed opaque ID generator.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpaqueIdGenerationError {
    /// The operating-system cryptographic random source was unavailable or failed.
    SourceUnavailable,
}

/// Source of unpredictable session and lease identifiers.
///
/// Production implementations must use an operating-system cryptographic random generator and
/// return an error instead of falling back to time, process IDs, counters, or weak randomness.
pub trait OpaqueIdSource {
    /// Returns a fresh session identifier.
    fn next_session_id(&mut self) -> Result<SessionId, OpaqueIdGenerationError>;

    /// Returns a fresh authorization-lease identifier.
    fn next_lease_id(&mut self) -> Result<LeaseId, OpaqueIdGenerationError>;
}

/// Failure reported by an operating-system-backed cryptographic random source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CryptographicRandomError {
    /// The operating-system cryptographic random source was unavailable or failed.
    SourceUnavailable,
    /// The destination was larger than the platform API can fill in one supported request.
    RequestTooLarge,
}

/// Fills caller-owned buffers with operating-system cryptographic randomness.
///
/// Production implementations must fail instead of falling back to timestamps, counters, or a
/// deterministic pseudo-random source. Deterministic implementations are permitted only in tests
/// and public synthetic-vector generation.
pub trait CryptographicRandomSource {
    /// Completely fills `destination` or returns an error without claiming success.
    fn fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), CryptographicRandomError>;
}

/// Time elapsed on an injected monotonic clock, expressed in milliseconds.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct MonotonicTime(u64);

impl MonotonicTime {
    /// Creates a monotonic timestamp from elapsed milliseconds.
    #[must_use]
    pub const fn from_millis(milliseconds: u64) -> Self {
        Self(milliseconds)
    }

    /// Returns the elapsed millisecond value.
    #[must_use]
    pub const fn as_millis(self) -> u64 {
        self.0
    }

    /// Adds a duration, returning `None` on precision loss or overflow.
    #[must_use]
    pub fn checked_add(self, duration: Duration) -> Option<Self> {
        let milliseconds = u64::try_from(duration.as_millis()).ok()?;
        self.0.checked_add(milliseconds).map(Self)
    }
}

/// Operation that an authorization lease can permit for exactly one entry.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum AuthorizationAction {
    /// Temporarily reveal a password in an approved UI surface.
    Reveal,
    /// Copy a password through the platform clipboard adapter.
    Copy,
    /// Begin or commit an edit through the application service.
    Edit,
}

/// Compact allow-list of actions. It cannot represent unknown flag bits.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AllowedActions(u8);

impl AllowedActions {
    const REVEAL_BIT: u8 = 1 << 0;
    const COPY_BIT: u8 = 1 << 1;
    const EDIT_BIT: u8 = 1 << 2;

    /// No actions.
    pub const NONE: Self = Self(0);
    /// Reveal only.
    pub const REVEAL: Self = Self(Self::REVEAL_BIT);
    /// Copy only.
    pub const COPY: Self = Self(Self::COPY_BIT);
    /// Edit only.
    pub const EDIT: Self = Self(Self::EDIT_BIT);

    /// Returns the union of two action sets.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns whether this set permits the requested action.
    #[must_use]
    pub const fn contains(self, action: AuthorizationAction) -> bool {
        let bit = match action {
            AuthorizationAction::Reveal => Self::REVEAL_BIT,
            AuthorizationAction::Copy => Self::COPY_BIT,
            AuthorizationAction::Edit => Self::EDIT_BIT,
        };
        self.0 & bit != 0
    }

    /// Returns whether no action is permitted.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// UI surface that requested a lease.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum AuthorizationSource {
    /// Full password-manager window.
    MainWindow,
    /// Short-lived panel opened from the floating ball.
    QuickPanel,
}

/// Whether a successful action consumes its lease.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LeaseUse {
    /// The lease remains valid until expiry or explicit revocation.
    Reusable,
    /// The first successful allowed action consumes the lease.
    SingleUse,
}

/// Encryption protection attached to an entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntryProtection {
    /// The entry is protected by the unlocked vault session.
    Standard,
    /// The entry also requires an authenticated secondary-password operation.
    SecondaryPassword,
}

/// Observable high-level vault state. Secret keys are deliberately not represented here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionStatus {
    /// No usable vault root key is held by the application core.
    Locked,
    /// A verified vault session exists; individual entry secrets remain on demand.
    Unlocked,
}

/// Cause of a transition to the locked state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LockReason {
    /// User selected “lock now”.
    Explicit,
    /// The configured inactivity deadline elapsed.
    InactivityTimeout,
    /// Windows reported that the workstation was locked.
    WorkstationLocked,
    /// Windows reported sleep or suspend.
    SystemSleep,
    /// Windows reported a user/session switch.
    UserSwitch,
    /// Application shutdown is revoking in-memory authority.
    ApplicationExit,
    /// A security or integrity failure forced a conservative lock.
    SecurityFailure,
}

/// Minimal target for security events emitted by a platform adapter.
///
/// Keeping this trait in the domain crate allows the Windows adapter to request a conservative
/// lock without depending on the application crate or gaining access to session internals.
pub trait SecurityEventLockTarget {
    /// Lowers authority in response to an operating-system security event.
    fn lock_for_security_event(&mut self, reason: LockReason);
}

#[cfg(test)]
mod tests {
    use super::{AllowedActions, AuthorizationAction, MonotonicTime};
    use core::time::Duration;

    #[test]
    fn action_sets_only_contain_explicit_actions() {
        let actions = AllowedActions::REVEAL.union(AllowedActions::COPY);

        assert!(actions.contains(AuthorizationAction::Reveal));
        assert!(actions.contains(AuthorizationAction::Copy));
        assert!(!actions.contains(AuthorizationAction::Edit));
    }

    #[test]
    fn monotonic_addition_rejects_overflow() {
        let time = MonotonicTime::from_millis(u64::MAX);

        assert_eq!(time.checked_add(Duration::from_millis(1)), None);
    }
}
