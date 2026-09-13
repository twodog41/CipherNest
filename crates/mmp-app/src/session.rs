use std::collections::HashMap;
use std::time::Instant;

use mmp_domain::{
    AllowedActions, AuthorizationAction, AuthorizationSource, EntryId, EntryProtection, LeaseId,
    LeaseUse, LockReason, MonotonicTime, OpaqueIdSource, SecurityEventLockTarget, SessionId,
    SessionStatus,
};

/// Source of monotonic time for authorization deadlines.
pub trait MonotonicClock {
    /// Returns time elapsed on a process-local monotonic timeline.
    fn now(&self) -> MonotonicTime;
}

/// Process-local monotonic clock backed by [`Instant`].
#[derive(Debug)]
pub struct SystemMonotonicClock {
    origin: Instant,
}

impl SystemMonotonicClock {
    /// Starts a new process-local monotonic timeline.
    #[must_use]
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Default for SystemMonotonicClock {
    fn default() -> Self {
        Self::new()
    }
}

impl MonotonicClock for SystemMonotonicClock {
    fn now(&self) -> MonotonicTime {
        let milliseconds = self.origin.elapsed().as_millis();
        let milliseconds = u64::try_from(milliseconds).unwrap_or(u64::MAX);
        MonotonicTime::from_millis(milliseconds)
    }
}

/// Capability proving that authenticated vault opening has already succeeded.
///
/// Its constructor is crate-private. UI adapters cannot manufacture an unlocked state by passing a
/// boolean or by changing their own presentation state.
#[derive(Debug)]
pub(crate) struct VerifiedUnlock {
    _private: (),
}

/// Crate-private proof that one protected entry DEK authenticated with its secondary password.
pub(crate) struct VerifiedSecondaryAuthorization {
    entry_id: EntryId,
    _private: (),
}

impl VerifiedSecondaryAuthorization {
    pub(crate) const fn after_authenticated_dek_open(entry_id: EntryId) -> Self {
        Self {
            entry_id,
            _private: (),
        }
    }
}

impl VerifiedUnlock {
    pub(crate) const fn after_authenticated_vault_open() -> Self {
        Self { _private: () }
    }
}

/// Maximum lifetime policy for leases created by a session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthorizationPolicy {
    max_lease_lifetime: core::time::Duration,
}

impl AuthorizationPolicy {
    /// Creates a policy. A zero maximum is rejected when a lease is requested.
    #[must_use]
    pub const fn new(max_lease_lifetime: core::time::Duration) -> Self {
        Self { max_lease_lifetime }
    }

    /// Returns the configured maximum lease lifetime.
    #[must_use]
    pub const fn max_lease_lifetime(self) -> core::time::Duration {
        self.max_lease_lifetime
    }
}

impl Default for AuthorizationPolicy {
    fn default() -> Self {
        Self::new(core::time::Duration::from_secs(5 * 60))
    }
}

/// Capability identifying one entry and its authoritative protection level.
///
/// This capability is created inside `mmp-app` from authoritative entry metadata. It has no public
/// constructor, so UI code cannot relabel a secondary-protected entry as standard.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EntryAuthorizationTarget {
    entry_id: EntryId,
    protection: EntryProtection,
    _private: (),
}

impl EntryAuthorizationTarget {
    /// Creates a target only after the application service has read authenticated entry metadata.
    pub(crate) const fn from_authenticated_metadata(
        entry_id: EntryId,
        protection: EntryProtection,
    ) -> Self {
        Self {
            entry_id,
            protection,
            _private: (),
        }
    }
}

/// Request to authorize a bounded set of operations on one authoritative entry target.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LeaseRequest {
    target: EntryAuthorizationTarget,
    actions: AllowedActions,
    source: AuthorizationSource,
    lifetime: core::time::Duration,
    lease_use: LeaseUse,
}

impl LeaseRequest {
    /// Creates a lease request. Validation happens inside [`VaultSession::issue_lease`].
    #[must_use]
    pub const fn new(
        target: EntryAuthorizationTarget,
        actions: AllowedActions,
        source: AuthorizationSource,
        lifetime: core::time::Duration,
        lease_use: LeaseUse,
    ) -> Self {
        Self {
            target,
            actions,
            source,
            lifetime,
            lease_use,
        }
    }
}

/// Minimal non-secret result returned after issuing a lease.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LeaseGrant {
    lease_id: LeaseId,
    expires_at: MonotonicTime,
}

impl LeaseGrant {
    /// Returns the opaque lease identifier.
    #[must_use]
    pub const fn lease_id(self) -> LeaseId {
        self.lease_id
    }

    /// Returns the monotonic expiry deadline.
    #[must_use]
    pub const fn expires_at(self) -> MonotonicTime {
        self.expires_at
    }
}

/// Error while changing the high-level vault session state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionTransitionError {
    /// Unlock was requested for an already unlocked session.
    AlreadyUnlocked,
    /// The injected production ID source returned an invalid all-zero value.
    InvalidSessionId,
    /// The operating-system cryptographic random source failed.
    IdGenerationFailed,
}

/// Error while creating an authorization lease.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LeaseIssueError {
    /// The vault has no verified unlocked session.
    VaultLocked,
    /// No operation was requested.
    EmptyActions,
    /// The requested lifetime was zero.
    ZeroLifetime,
    /// The requested lifetime exceeded policy.
    LifetimeTooLong,
    /// The monotonic deadline could not be represented.
    DeadlineOverflow,
    /// The injected production ID source returned an invalid all-zero value.
    InvalidLeaseId,
    /// The operating-system cryptographic random source failed.
    IdGenerationFailed,
    /// The ID source repeated an identifier that is still active.
    DuplicateLeaseId,
    /// This milestone cannot issue a protected-entry lease without authenticated decryption proof.
    SecondaryVerificationRequired,
    /// An internal secondary proof did not match the authenticated protected target.
    InvalidSecondaryVerification,
}

/// Error while attempting to use an authorization lease.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthorizationError {
    /// The vault locked before the operation was authorized.
    VaultLocked,
    /// The lease does not exist or has already been consumed/revoked.
    UnknownLease,
    /// The lease deadline elapsed.
    Expired,
    /// The lease belongs to a different entry.
    WrongEntry,
    /// The lease does not permit the requested operation.
    ActionNotAllowed,
}

/// Non-secret summary of a lock operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LockReport {
    /// Whether an unlocked session actually transitioned to locked.
    pub changed: bool,
    /// Number of active authorization leases revoked by the lock.
    pub revoked_leases: usize,
    /// Security event that requested the lock.
    pub reason: LockReason,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum InternalSessionState {
    Locked,
    Unlocked { session_id: SessionId },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct AuthorizationLease {
    session_id: SessionId,
    entry_id: EntryId,
    actions: AllowedActions,
    source: AuthorizationSource,
    created_at: MonotonicTime,
    expires_at: MonotonicTime,
    lease_use: LeaseUse,
}

/// Single owner of unlocked-session state and all short-lived entry authorization.
///
/// The UI must not mirror this state as an independent source of truth.
#[derive(Debug)]
pub struct VaultSession<C, I> {
    state: InternalSessionState,
    clock: C,
    ids: I,
    policy: AuthorizationPolicy,
    leases: HashMap<LeaseId, AuthorizationLease>,
    last_lock_reason: Option<LockReason>,
}

impl<C, I> VaultSession<C, I>
where
    C: MonotonicClock,
    I: OpaqueIdSource,
{
    /// Creates a locked session controller.
    #[must_use]
    pub fn new(clock: C, ids: I, policy: AuthorizationPolicy) -> Self {
        Self {
            state: InternalSessionState::Locked,
            clock,
            ids,
            policy,
            leases: HashMap::new(),
            last_lock_reason: None,
        }
    }

    /// Returns the non-secret high-level state.
    #[must_use]
    pub const fn status(&self) -> SessionStatus {
        match self.state {
            InternalSessionState::Locked => SessionStatus::Locked,
            InternalSessionState::Unlocked { .. } => SessionStatus::Unlocked,
        }
    }

    /// Completes an unlock only when an unforgeable verified capability is supplied.
    pub(crate) fn complete_verified_unlock(
        &mut self,
        _verified: VerifiedUnlock,
    ) -> Result<(), SessionTransitionError> {
        if matches!(self.state, InternalSessionState::Unlocked { .. }) {
            return Err(SessionTransitionError::AlreadyUnlocked);
        }

        let session_id = self
            .ids
            .next_session_id()
            .map_err(|_| SessionTransitionError::IdGenerationFailed)?;
        if session_id.is_zero() {
            return Err(SessionTransitionError::InvalidSessionId);
        }

        self.leases.clear();
        self.last_lock_reason = None;
        self.state = InternalSessionState::Unlocked { session_id };
        Ok(())
    }

    /// Locks the vault and revokes every lease, regardless of source or action.
    #[must_use]
    pub fn lock(&mut self, reason: LockReason) -> LockReport {
        let changed = matches!(self.state, InternalSessionState::Unlocked { .. });
        let revoked_leases = self.leases.len();
        self.leases.clear();
        self.state = InternalSessionState::Locked;
        self.last_lock_reason = Some(reason);
        LockReport {
            changed,
            revoked_leases,
            reason,
        }
    }

    /// Returns the most recent event that requested a lock.
    #[must_use]
    pub const fn last_lock_reason(&self) -> Option<LockReason> {
        self.last_lock_reason
    }

    /// Issues a lease for a standard entry in the current verified session.
    ///
    /// Protected entries are rejected through this public path; only the application service's
    /// crate-private authenticated-DEK path can supply their secondary proof.
    pub fn issue_lease(&mut self, request: LeaseRequest) -> Result<LeaseGrant, LeaseIssueError> {
        self.issue_lease_with_secondary_proof(request, None)
    }

    /// Issues a protected-entry lease only after the application service supplies DEK-open proof.
    pub(crate) fn issue_verified_secondary_lease(
        &mut self,
        request: LeaseRequest,
        verified: VerifiedSecondaryAuthorization,
    ) -> Result<LeaseGrant, LeaseIssueError> {
        self.issue_lease_with_secondary_proof(request, Some(verified.entry_id))
    }

    fn issue_lease_with_secondary_proof(
        &mut self,
        request: LeaseRequest,
        verified_secondary_entry: Option<EntryId>,
    ) -> Result<LeaseGrant, LeaseIssueError> {
        let session_id = match self.state {
            InternalSessionState::Locked => return Err(LeaseIssueError::VaultLocked),
            InternalSessionState::Unlocked { session_id } => session_id,
        };
        if request.actions.is_empty() {
            return Err(LeaseIssueError::EmptyActions);
        }
        if request.lifetime.is_zero() {
            return Err(LeaseIssueError::ZeroLifetime);
        }
        if request.lifetime > self.policy.max_lease_lifetime() {
            return Err(LeaseIssueError::LifetimeTooLong);
        }
        match (request.target.protection, verified_secondary_entry) {
            (EntryProtection::SecondaryPassword, Some(verified_entry))
                if verified_entry == request.target.entry_id => {}
            (EntryProtection::SecondaryPassword, None) => {
                return Err(LeaseIssueError::SecondaryVerificationRequired);
            }
            (EntryProtection::Standard, None) => {}
            _ => return Err(LeaseIssueError::InvalidSecondaryVerification),
        }

        let created_at = self.clock.now();
        let expires_at = created_at
            .checked_add(request.lifetime)
            .ok_or(LeaseIssueError::DeadlineOverflow)?;
        let lease_id = self
            .ids
            .next_lease_id()
            .map_err(|_| LeaseIssueError::IdGenerationFailed)?;
        if lease_id.is_zero() {
            return Err(LeaseIssueError::InvalidLeaseId);
        }
        if self.leases.contains_key(&lease_id) {
            return Err(LeaseIssueError::DuplicateLeaseId);
        }

        self.leases.insert(
            lease_id,
            AuthorizationLease {
                session_id,
                entry_id: request.target.entry_id,
                actions: request.actions,
                source: request.source,
                created_at,
                expires_at,
                lease_use: request.lease_use,
            },
        );
        Ok(LeaseGrant {
            lease_id,
            expires_at,
        })
    }

    pub(crate) fn contains_lease(&self, lease_id: LeaseId) -> bool {
        self.leases.contains_key(&lease_id)
    }

    /// Authorizes one action and consumes a single-use lease only after a successful match.
    pub fn authorize_action(
        &mut self,
        lease_id: LeaseId,
        entry_id: EntryId,
        action: AuthorizationAction,
    ) -> Result<(), AuthorizationError> {
        let session_id = match self.state {
            InternalSessionState::Locked => return Err(AuthorizationError::VaultLocked),
            InternalSessionState::Unlocked { session_id } => session_id,
        };
        let now = self.clock.now();
        let Some(lease) = self.leases.get(&lease_id).copied() else {
            return Err(AuthorizationError::UnknownLease);
        };

        if now >= lease.expires_at {
            self.leases.remove(&lease_id);
            return Err(AuthorizationError::Expired);
        }
        if lease.session_id != session_id {
            self.leases.remove(&lease_id);
            return Err(AuthorizationError::UnknownLease);
        }
        if lease.entry_id != entry_id {
            return Err(AuthorizationError::WrongEntry);
        }
        if !lease.actions.contains(action) {
            return Err(AuthorizationError::ActionNotAllowed);
        }

        if lease.lease_use == LeaseUse::SingleUse {
            self.leases.remove(&lease_id);
        }
        Ok(())
    }

    /// Revokes every lease created by one UI surface.
    #[must_use]
    pub fn revoke_source(&mut self, source: AuthorizationSource) -> usize {
        let before = self.leases.len();
        self.leases.retain(|_, lease| lease.source != source);
        before - self.leases.len()
    }

    /// Revokes every lease tied to an entry after modification or deletion.
    #[must_use]
    pub fn revoke_entry(&mut self, entry_id: EntryId) -> usize {
        let before = self.leases.len();
        self.leases.retain(|_, lease| lease.entry_id != entry_id);
        before - self.leases.len()
    }

    /// Removes expired leases and returns the number of remaining active leases.
    pub fn active_lease_count(&mut self) -> usize {
        let now = self.clock.now();
        self.leases.retain(|_, lease| now < lease.expires_at);
        self.leases.len()
    }
}

impl<C, I> SecurityEventLockTarget for VaultSession<C, I>
where
    C: MonotonicClock,
    I: OpaqueIdSource,
{
    fn lock_for_security_event(&mut self, reason: LockReason) {
        let _report = self.lock(reason);
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::rc::Rc;
    use std::time::Duration;

    use mmp_domain::{
        AllowedActions, AuthorizationAction, AuthorizationSource, EntryId, EntryProtection,
        LeaseId, LeaseUse, LockReason, MonotonicTime, OpaqueIdGenerationError, OpaqueIdSource,
        SecurityEventLockTarget, SessionId, SessionStatus,
    };

    use super::{
        AuthorizationError, AuthorizationPolicy, EntryAuthorizationTarget, LeaseGrant,
        LeaseIssueError, LeaseRequest, MonotonicClock, SessionTransitionError, VaultSession,
        VerifiedSecondaryAuthorization, VerifiedUnlock,
    };

    #[derive(Clone, Debug)]
    struct FakeClock {
        milliseconds: Rc<Cell<u64>>,
    }

    impl FakeClock {
        fn new(milliseconds: u64) -> Self {
            Self {
                milliseconds: Rc::new(Cell::new(milliseconds)),
            }
        }

        fn advance(&self, milliseconds: u64) {
            self.milliseconds
                .set(self.milliseconds.get().saturating_add(milliseconds));
        }
    }

    impl MonotonicClock for FakeClock {
        fn now(&self) -> MonotonicTime {
            MonotonicTime::from_millis(self.milliseconds.get())
        }
    }

    #[derive(Debug)]
    struct SequentialIds {
        next_session: u128,
        next_lease: u128,
        repeat_lease: bool,
    }

    impl SequentialIds {
        const fn new() -> Self {
            Self {
                next_session: 1,
                next_lease: 100,
                repeat_lease: false,
            }
        }

        const fn repeating_lease() -> Self {
            Self {
                next_session: 1,
                next_lease: 100,
                repeat_lease: true,
            }
        }
    }

    impl OpaqueIdSource for SequentialIds {
        fn next_session_id(&mut self) -> Result<SessionId, OpaqueIdGenerationError> {
            let value = self.next_session;
            self.next_session = self.next_session.saturating_add(1);
            Ok(SessionId::from_u128(value))
        }

        fn next_lease_id(&mut self) -> Result<LeaseId, OpaqueIdGenerationError> {
            let value = self.next_lease;
            if !self.repeat_lease {
                self.next_lease = self.next_lease.saturating_add(1);
            }
            Ok(LeaseId::from_u128(value))
        }
    }

    #[derive(Debug)]
    struct FailingIds {
        session_succeeds: bool,
    }

    impl OpaqueIdSource for FailingIds {
        fn next_session_id(&mut self) -> Result<SessionId, OpaqueIdGenerationError> {
            if self.session_succeeds {
                Ok(SessionId::from_u128(1))
            } else {
                Err(OpaqueIdGenerationError::SourceUnavailable)
            }
        }

        fn next_lease_id(&mut self) -> Result<LeaseId, OpaqueIdGenerationError> {
            Err(OpaqueIdGenerationError::SourceUnavailable)
        }
    }

    type TestSession = VaultSession<FakeClock, SequentialIds>;

    fn new_session(clock: FakeClock) -> TestSession {
        VaultSession::new(
            clock,
            SequentialIds::new(),
            AuthorizationPolicy::new(Duration::from_secs(60)),
        )
    }

    fn unlock(session: &mut TestSession) {
        assert_eq!(
            session.complete_verified_unlock(VerifiedUnlock::after_authenticated_vault_open()),
            Ok(())
        );
    }

    fn request(
        entry: u128,
        actions: AllowedActions,
        source: AuthorizationSource,
        lifetime_seconds: u64,
        lease_use: LeaseUse,
    ) -> LeaseRequest {
        LeaseRequest::new(
            EntryAuthorizationTarget {
                entry_id: EntryId::from_u128(entry),
                protection: EntryProtection::Standard,
                _private: (),
            },
            actions,
            source,
            Duration::from_secs(lifetime_seconds),
            lease_use,
        )
    }

    fn grant(result: Result<LeaseGrant, LeaseIssueError>) -> LeaseGrant {
        match result {
            Ok(grant) => grant,
            Err(error) => panic!("expected lease grant, received {error:?}"),
        }
    }

    #[test]
    fn starts_locked_and_rejects_authorization() {
        let clock = FakeClock::new(0);
        let mut session = new_session(clock);

        assert_eq!(session.status(), SessionStatus::Locked);
        assert_eq!(
            session.issue_lease(request(
                1,
                AllowedActions::COPY,
                AuthorizationSource::MainWindow,
                10,
                LeaseUse::SingleUse,
            )),
            Err(LeaseIssueError::VaultLocked)
        );
    }

    #[test]
    fn verified_unlock_is_the_only_valid_unlock_transition() {
        let clock = FakeClock::new(0);
        let mut session = new_session(clock);

        unlock(&mut session);

        assert_eq!(session.status(), SessionStatus::Unlocked);
        assert_eq!(
            session.complete_verified_unlock(VerifiedUnlock::after_authenticated_vault_open()),
            Err(SessionTransitionError::AlreadyUnlocked)
        );
    }

    #[test]
    fn zero_session_id_from_random_source_is_rejected() {
        let clock = FakeClock::new(0);
        let ids = SequentialIds {
            next_session: 0,
            next_lease: 100,
            repeat_lease: false,
        };
        let mut session = VaultSession::new(clock, ids, AuthorizationPolicy::default());

        assert_eq!(
            session.complete_verified_unlock(VerifiedUnlock::after_authenticated_vault_open()),
            Err(SessionTransitionError::InvalidSessionId)
        );
        assert_eq!(session.status(), SessionStatus::Locked);
    }

    #[test]
    fn random_source_failure_keeps_unlock_locked() {
        let clock = FakeClock::new(0);
        let ids = FailingIds {
            session_succeeds: false,
        };
        let mut session = VaultSession::new(clock, ids, AuthorizationPolicy::default());

        assert_eq!(
            session.complete_verified_unlock(VerifiedUnlock::after_authenticated_vault_open()),
            Err(SessionTransitionError::IdGenerationFailed)
        );
        assert_eq!(session.status(), SessionStatus::Locked);
    }

    #[test]
    fn random_source_failure_rejects_lease_without_partial_grant() {
        let clock = FakeClock::new(0);
        let ids = FailingIds {
            session_succeeds: true,
        };
        let mut session = VaultSession::new(clock, ids, AuthorizationPolicy::default());
        assert_eq!(
            session.complete_verified_unlock(VerifiedUnlock::after_authenticated_vault_open()),
            Ok(())
        );

        assert_eq!(
            session.issue_lease(request(
                1,
                AllowedActions::COPY,
                AuthorizationSource::MainWindow,
                10,
                LeaseUse::SingleUse,
            )),
            Err(LeaseIssueError::IdGenerationFailed)
        );
        assert_eq!(session.active_lease_count(), 0);
    }

    #[test]
    fn every_lock_reason_revokes_all_leases() {
        let reasons = [
            LockReason::Explicit,
            LockReason::InactivityTimeout,
            LockReason::WorkstationLocked,
            LockReason::SystemSleep,
            LockReason::UserSwitch,
            LockReason::ApplicationExit,
            LockReason::SecurityFailure,
        ];

        for reason in reasons {
            let clock = FakeClock::new(0);
            let mut session = new_session(clock);
            unlock(&mut session);
            let _grant = grant(session.issue_lease(request(
                1,
                AllowedActions::REVEAL,
                AuthorizationSource::MainWindow,
                10,
                LeaseUse::Reusable,
            )));

            let report = session.lock(reason);

            assert!(report.changed);
            assert_eq!(report.revoked_leases, 1);
            assert_eq!(report.reason, reason);
            assert_eq!(session.status(), SessionStatus::Locked);
            assert_eq!(session.active_lease_count(), 0);
            assert_eq!(session.last_lock_reason(), Some(reason));
        }
    }

    #[test]
    fn locking_an_already_locked_session_stays_locked() {
        let clock = FakeClock::new(0);
        let mut session = new_session(clock);

        let report = session.lock(LockReason::WorkstationLocked);

        assert!(!report.changed);
        assert_eq!(report.revoked_leases, 0);
        assert_eq!(session.status(), SessionStatus::Locked);
        assert_eq!(
            session.last_lock_reason(),
            Some(LockReason::WorkstationLocked)
        );
    }

    #[test]
    fn platform_security_event_trait_revokes_session_authority() {
        let clock = FakeClock::new(0);
        let mut session = new_session(clock);
        unlock(&mut session);
        let _lease = grant(session.issue_lease(request(
            1,
            AllowedActions::REVEAL,
            AuthorizationSource::QuickPanel,
            10,
            LeaseUse::Reusable,
        )));

        session.lock_for_security_event(LockReason::WorkstationLocked);

        assert_eq!(session.status(), SessionStatus::Locked);
        assert_eq!(session.active_lease_count(), 0);
        assert_eq!(
            session.last_lock_reason(),
            Some(LockReason::WorkstationLocked)
        );
    }

    #[test]
    fn old_lease_stays_invalid_after_reunlock() {
        let clock = FakeClock::new(0);
        let mut session = new_session(clock);
        unlock(&mut session);
        let old = grant(session.issue_lease(request(
            1,
            AllowedActions::COPY,
            AuthorizationSource::MainWindow,
            10,
            LeaseUse::Reusable,
        )));
        let _report = session.lock(LockReason::Explicit);
        unlock(&mut session);

        assert_eq!(
            session.authorize_action(
                old.lease_id(),
                EntryId::from_u128(1),
                AuthorizationAction::Copy,
            ),
            Err(AuthorizationError::UnknownLease)
        );
    }

    #[test]
    fn lease_is_bound_to_entry_and_action() {
        let clock = FakeClock::new(0);
        let mut session = new_session(clock);
        unlock(&mut session);
        let lease = grant(session.issue_lease(request(
            1,
            AllowedActions::REVEAL,
            AuthorizationSource::MainWindow,
            10,
            LeaseUse::Reusable,
        )));

        assert_eq!(
            session.authorize_action(
                lease.lease_id(),
                EntryId::from_u128(2),
                AuthorizationAction::Reveal,
            ),
            Err(AuthorizationError::WrongEntry)
        );
        assert_eq!(
            session.authorize_action(
                lease.lease_id(),
                EntryId::from_u128(1),
                AuthorizationAction::Copy,
            ),
            Err(AuthorizationError::ActionNotAllowed)
        );
        assert_eq!(
            session.authorize_action(
                lease.lease_id(),
                EntryId::from_u128(1),
                AuthorizationAction::Reveal,
            ),
            Ok(())
        );
    }

    #[test]
    fn expiry_uses_monotonic_time_and_removes_lease() {
        let clock = FakeClock::new(500);
        let mut session = new_session(clock.clone());
        unlock(&mut session);
        let lease = grant(session.issue_lease(request(
            1,
            AllowedActions::REVEAL,
            AuthorizationSource::MainWindow,
            2,
            LeaseUse::Reusable,
        )));
        assert_eq!(lease.expires_at(), MonotonicTime::from_millis(2_500));
        clock.advance(2_000);

        assert_eq!(
            session.authorize_action(
                lease.lease_id(),
                EntryId::from_u128(1),
                AuthorizationAction::Reveal,
            ),
            Err(AuthorizationError::Expired)
        );
        assert_eq!(session.active_lease_count(), 0);
    }

    #[test]
    fn single_use_lease_is_consumed_only_after_success() {
        let clock = FakeClock::new(0);
        let mut session = new_session(clock);
        unlock(&mut session);
        let lease = grant(session.issue_lease(request(
            1,
            AllowedActions::COPY,
            AuthorizationSource::MainWindow,
            10,
            LeaseUse::SingleUse,
        )));

        assert_eq!(
            session.authorize_action(
                lease.lease_id(),
                EntryId::from_u128(2),
                AuthorizationAction::Copy,
            ),
            Err(AuthorizationError::WrongEntry)
        );
        assert_eq!(
            session.authorize_action(
                lease.lease_id(),
                EntryId::from_u128(1),
                AuthorizationAction::Copy,
            ),
            Ok(())
        );
        assert_eq!(
            session.authorize_action(
                lease.lease_id(),
                EntryId::from_u128(1),
                AuthorizationAction::Copy,
            ),
            Err(AuthorizationError::UnknownLease)
        );
    }

    #[test]
    fn quick_panel_focus_loss_only_revokes_quick_panel_leases() {
        let clock = FakeClock::new(0);
        let mut session = new_session(clock);
        unlock(&mut session);
        let main = grant(session.issue_lease(request(
            1,
            AllowedActions::REVEAL,
            AuthorizationSource::MainWindow,
            10,
            LeaseUse::Reusable,
        )));
        let panel = grant(session.issue_lease(request(
            2,
            AllowedActions::REVEAL,
            AuthorizationSource::QuickPanel,
            10,
            LeaseUse::Reusable,
        )));

        assert_eq!(session.revoke_source(AuthorizationSource::QuickPanel), 1);
        assert_eq!(
            session.authorize_action(
                panel.lease_id(),
                EntryId::from_u128(2),
                AuthorizationAction::Reveal,
            ),
            Err(AuthorizationError::UnknownLease)
        );
        assert_eq!(
            session.authorize_action(
                main.lease_id(),
                EntryId::from_u128(1),
                AuthorizationAction::Reveal,
            ),
            Ok(())
        );
    }

    #[test]
    fn entry_change_revokes_all_actions_for_that_entry() {
        let clock = FakeClock::new(0);
        let mut session = new_session(clock);
        unlock(&mut session);
        let _first = grant(session.issue_lease(request(
            1,
            AllowedActions::REVEAL,
            AuthorizationSource::MainWindow,
            10,
            LeaseUse::Reusable,
        )));
        let _second = grant(session.issue_lease(request(
            1,
            AllowedActions::EDIT,
            AuthorizationSource::QuickPanel,
            10,
            LeaseUse::Reusable,
        )));
        let _other = grant(session.issue_lease(request(
            2,
            AllowedActions::COPY,
            AuthorizationSource::MainWindow,
            10,
            LeaseUse::Reusable,
        )));

        assert_eq!(session.revoke_entry(EntryId::from_u128(1)), 2);
        assert_eq!(session.active_lease_count(), 1);
    }

    #[test]
    fn invalid_lifetimes_and_empty_actions_are_rejected() {
        let clock = FakeClock::new(0);
        let mut session = new_session(clock);
        unlock(&mut session);

        assert_eq!(
            session.issue_lease(request(
                1,
                AllowedActions::NONE,
                AuthorizationSource::MainWindow,
                10,
                LeaseUse::Reusable,
            )),
            Err(LeaseIssueError::EmptyActions)
        );
        assert_eq!(
            session.issue_lease(request(
                1,
                AllowedActions::COPY,
                AuthorizationSource::MainWindow,
                0,
                LeaseUse::Reusable,
            )),
            Err(LeaseIssueError::ZeroLifetime)
        );
        assert_eq!(
            session.issue_lease(request(
                1,
                AllowedActions::COPY,
                AuthorizationSource::MainWindow,
                61,
                LeaseUse::Reusable,
            )),
            Err(LeaseIssueError::LifetimeTooLong)
        );
    }

    #[test]
    fn deadline_overflow_is_rejected() {
        let clock = FakeClock::new(u64::MAX - 500);
        let mut session = new_session(clock);
        unlock(&mut session);

        assert_eq!(
            session.issue_lease(request(
                1,
                AllowedActions::COPY,
                AuthorizationSource::MainWindow,
                1,
                LeaseUse::Reusable,
            )),
            Err(LeaseIssueError::DeadlineOverflow)
        );
    }

    #[test]
    fn zero_lease_id_from_random_source_is_rejected() {
        let clock = FakeClock::new(0);
        let ids = SequentialIds {
            next_session: 1,
            next_lease: 0,
            repeat_lease: false,
        };
        let mut session = VaultSession::new(clock, ids, AuthorizationPolicy::default());
        assert_eq!(
            session.complete_verified_unlock(VerifiedUnlock::after_authenticated_vault_open()),
            Ok(())
        );

        assert_eq!(
            session.issue_lease(request(
                1,
                AllowedActions::COPY,
                AuthorizationSource::MainWindow,
                10,
                LeaseUse::Reusable,
            )),
            Err(LeaseIssueError::InvalidLeaseId)
        );
    }

    #[test]
    fn secondary_entry_cannot_be_downgraded_to_unverified_lease() {
        let clock = FakeClock::new(0);
        let mut session = new_session(clock);
        unlock(&mut session);
        let protected = LeaseRequest::new(
            EntryAuthorizationTarget {
                entry_id: EntryId::from_u128(1),
                protection: EntryProtection::SecondaryPassword,
                _private: (),
            },
            AllowedActions::REVEAL.union(AllowedActions::COPY),
            AuthorizationSource::QuickPanel,
            Duration::from_secs(10),
            LeaseUse::Reusable,
        );

        assert_eq!(
            session.issue_lease(protected),
            Err(LeaseIssueError::SecondaryVerificationRequired)
        );
        assert_eq!(
            session.issue_verified_secondary_lease(
                protected,
                VerifiedSecondaryAuthorization::after_authenticated_dek_open(EntryId::from_u128(2)),
            ),
            Err(LeaseIssueError::InvalidSecondaryVerification)
        );
        let _verified = grant(session.issue_verified_secondary_lease(
            protected,
            VerifiedSecondaryAuthorization::after_authenticated_dek_open(EntryId::from_u128(1)),
        ));
        assert_eq!(session.active_lease_count(), 1);
        assert_eq!(
            session.issue_verified_secondary_lease(
                request(
                    3,
                    AllowedActions::REVEAL,
                    AuthorizationSource::MainWindow,
                    10,
                    LeaseUse::Reusable,
                ),
                VerifiedSecondaryAuthorization::after_authenticated_dek_open(EntryId::from_u128(3)),
            ),
            Err(LeaseIssueError::InvalidSecondaryVerification)
        );
    }

    #[test]
    fn duplicate_active_lease_id_is_rejected_without_overwrite() {
        let clock = FakeClock::new(0);
        let mut session = VaultSession::new(
            clock,
            SequentialIds::repeating_lease(),
            AuthorizationPolicy::default(),
        );
        assert_eq!(
            session.complete_verified_unlock(VerifiedUnlock::after_authenticated_vault_open()),
            Ok(())
        );
        let request = request(
            1,
            AllowedActions::COPY,
            AuthorizationSource::MainWindow,
            10,
            LeaseUse::Reusable,
        );
        let _first = grant(session.issue_lease(request));

        assert_eq!(
            session.issue_lease(request),
            Err(LeaseIssueError::DuplicateLeaseId)
        );
        assert_eq!(session.active_lease_count(), 1);
    }
}
