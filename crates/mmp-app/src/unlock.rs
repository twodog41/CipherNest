use core::fmt;
use core::time::Duration;
use std::collections::HashMap;

use mmp_crypto::{CryptoError, SecretBytes, SecretKey, derive_secondary_password_key};
use mmp_domain::{
    AllowedActions, AuditEventId, AuthorizationAction, AuthorizationSource,
    CryptographicRandomSource, EntryId, EntryProtection, HistoryId, LeaseId, LeaseUse, LockReason,
    OpaqueIdSource, SecurityEventLockTarget, SessionStatus, VaultId,
};
use mmp_vault::{
    AuditChangedFieldsV1, AuditEventTypeV1, EncryptedEntryV1, EntryCryptographicError,
    EntryMetadataV1, EntryModificationCredentialV1, EntryProtectionDescriptorV1, EntrySecretV1,
    HistoryPruneSelectionV1, HistoryReasonV1, MAX_AUDIT_NAME_LENGTH, NewEntryProtectionV1,
    OpenedStructuredVaultV1, PasswordHistoryPolicyV1, PasswordReplacementV1, StructuredVaultError,
    VaultMutationErrorV1, VaultSettingsV1, open_current_entry_secret_v1,
    open_history_entry_secret_v1, open_protected_entry_dek_v1, open_standard_entry_dek_v1,
    open_structured_vault_v1, open_structured_vault_with_authenticated_root_v1,
    prepare_change_settings_from_authenticated_open_v1,
    prepare_create_entry_from_authenticated_open_v1,
    prepare_delete_entry_from_authenticated_open_v1,
    prepare_modify_entry_from_authenticated_open_v1,
    prepare_prune_entry_history_from_authenticated_open_v1,
    prepare_restore_entry_history_from_authenticated_open_v1,
};

use crate::session::{
    AuthorizationError, AuthorizationPolicy, EntryAuthorizationTarget, LeaseGrant, LeaseIssueError,
    LeaseRequest, LockReport, MonotonicClock, SessionTransitionError, VaultSession,
    VerifiedSecondaryAuthorization, VerifiedUnlock,
};

/// Non-secret authenticated information safe for the shell to display after unlock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnlockedVaultSummary {
    revision: u64,
    entry_count: usize,
}

/// Minimal authenticated entry metadata that an unlocked UI may render.
///
/// Passwords, secondary-password hints, URLs, notes, arbitrary tags, ciphertext, and key material
/// are deliberately absent. A credential-file name is exposed only when its reserved encrypted
/// metadata marker is present. The remaining metadata can still be sensitive, so this value is
/// only produced while the application service owns an authenticated unlocked context.
#[derive(Clone, Eq, PartialEq)]
pub struct AuthenticatedEntrySummary {
    entry_id: EntryId,
    name: String,
    username: String,
    secondary_password_protected: bool,
    expires_at_unix_millis: Option<u64>,
    credential_file_name: Option<String>,
}

impl AuthenticatedEntrySummary {
    /// Opaque identity used by later authorized entry commands.
    #[must_use]
    pub const fn entry_id(&self) -> EntryId {
        self.entry_id
    }

    /// User-visible entry name from the authenticated payload.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Optional user-visible account name from the authenticated payload.
    #[must_use]
    pub fn username(&self) -> &str {
        &self.username
    }

    /// Whether reveal, copy, and edit require secondary-password authentication.
    #[must_use]
    pub const fn secondary_password_protected(&self) -> bool {
        self.secondary_password_protected
    }

    /// Optional reminder deadline; absence means permanently valid.
    #[must_use]
    pub const fn expires_at_unix_millis(&self) -> Option<u64> {
        self.expires_at_unix_millis
    }

    /// Original filename when this entry stores an imported UTF-8 credential file.
    #[must_use]
    pub fn credential_file_name(&self) -> Option<&str> {
        self.credential_file_name.as_deref()
    }
}

impl fmt::Debug for AuthenticatedEntrySummary {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthenticatedEntrySummary")
            .field("entry_id", &"[REDACTED]")
            .field("metadata", &"[REDACTED]")
            .field(
                "secondary_password_protected",
                &self.secondary_password_protected,
            )
            .finish()
    }
}

/// Password-free audit metadata copied from an authenticated vault.
#[derive(Clone, Eq, PartialEq)]
pub struct AuthenticatedAuditEventSummary {
    sequence: u64,
    timestamp_unix_millis: u64,
    event_type: AuditEventTypeV1,
    entry_name_snapshot: Option<String>,
    changed_fields: AuditChangedFieldsV1,
}

impl AuthenticatedAuditEventSummary {
    /// Sequence in the authenticated append-only chain.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Event time as Unix epoch milliseconds.
    #[must_use]
    pub const fn timestamp_unix_millis(&self) -> u64 {
        self.timestamp_unix_millis
    }

    /// Closed, password-free event type.
    #[must_use]
    pub const fn event_type(&self) -> AuditEventTypeV1 {
        self.event_type
    }

    /// Entry name at the time of the event, absent for vault-wide events.
    #[must_use]
    pub fn entry_name_snapshot(&self) -> Option<&str> {
        self.entry_name_snapshot.as_deref()
    }

    /// Closed set of changed field names; it never contains field values.
    #[must_use]
    pub const fn changed_fields(&self) -> AuditChangedFieldsV1 {
        self.changed_fields
    }
}

impl fmt::Debug for AuthenticatedAuditEventSummary {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthenticatedAuditEventSummary")
            .field("sequence", &self.sequence)
            .field("timestamp_unix_millis", &self.timestamp_unix_millis)
            .field("event_type", &self.event_type)
            .field(
                "entry_name_snapshot",
                &self.entry_name_snapshot.as_ref().map(|_| "[REDACTED]"),
            )
            .field("changed_fields", &self.changed_fields)
            .finish()
    }
}

/// Password-free metadata for one encrypted password-history snapshot.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct AuthenticatedHistorySummary {
    history_id: HistoryId,
    created_at_unix_millis: u64,
    reason: HistoryReasonV1,
}

impl AuthenticatedHistorySummary {
    #[must_use]
    pub const fn history_id(self) -> HistoryId {
        self.history_id
    }

    #[must_use]
    pub const fn created_at_unix_millis(self) -> u64 {
        self.created_at_unix_millis
    }

    #[must_use]
    pub const fn reason(self) -> HistoryReasonV1 {
        self.reason
    }
}

impl fmt::Debug for AuthenticatedHistorySummary {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthenticatedHistorySummary")
            .field("history_id", &"[REDACTED]")
            .field("created_at_unix_millis", &self.created_at_unix_millis)
            .field("reason", &self.reason)
            .finish()
    }
}

/// Authenticated metadata needed to ask for one protected entry's secondary password.
///
/// This value is available only while the outer vault is unlocked. The hint is user-authored and
/// may itself be sensitive, so `Debug` deliberately redacts all fields.
#[derive(Clone, Eq, PartialEq)]
pub struct SecondaryPasswordChallenge {
    entry_id: EntryId,
    name: String,
    hint: String,
}

impl SecondaryPasswordChallenge {
    /// Entry that must be used for the subsequent secondary-authenticated lease request.
    #[must_use]
    pub const fn entry_id(&self) -> EntryId {
        self.entry_id
    }

    /// Authenticated entry name for the verification dialog.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// User-authored secondary-password hint from the authenticated payload.
    #[must_use]
    pub fn hint(&self) -> &str {
        &self.hint
    }
}

impl fmt::Debug for SecondaryPasswordChallenge {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecondaryPasswordChallenge")
            .field("entry_id", &"[REDACTED]")
            .field("name", &"[REDACTED]")
            .field("hint", &"[REDACTED]")
            .finish()
    }
}

/// Failure while requesting authenticated entry metadata for an unlocked UI.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthenticatedVaultViewError {
    /// No authenticated vault context exists.
    VaultLocked,
    /// The opaque entry ID does not exist in the authenticated payload.
    EntryNotFound,
    /// A search query exceeded the same fixed bound as an audit name snapshot.
    SearchQueryTooLong,
}

/// Failure while resolving whether an entry requires secondary authentication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecondaryPasswordChallengeError {
    /// No authenticated vault context exists.
    VaultLocked,
    /// The opaque entry ID does not exist in the authenticated payload.
    EntryNotFound,
    /// The entry is standard and must use the normal lease path.
    SecondaryPasswordNotRequired,
}

/// Opaque one-shot candidate produced from the currently authenticated application context.
///
/// Callers can persist its encrypted bytes but cannot construct or alter the capability through
/// public fields. Committing it re-authenticates every layer against the still-current root
/// context and rejects stale-session use.
pub struct PreparedEntryCreationV1 {
    base_vault_id: VaultId,
    base_revision: u64,
    entry_id: EntryId,
    candidate_container: Vec<u8>,
}

/// Opaque one-shot entry-modification candidate produced by the authenticated application.
pub struct PreparedEntryModificationV1 {
    base_vault_id: VaultId,
    base_revision: u64,
    entry_id: EntryId,
    updated_at_unix_millis: u64,
    candidate_container: Vec<u8>,
}

/// Opaque one-shot entry-deletion candidate produced by the authenticated application.
pub struct PreparedEntryDeletionV1 {
    base_vault_id: VaultId,
    base_revision: u64,
    entry_id: EntryId,
    candidate_container: Vec<u8>,
}

/// Opaque one-shot settings candidate produced by the authenticated application.
pub struct PreparedSettingsChangeV1 {
    base_vault_id: VaultId,
    base_revision: u64,
    new_settings: VaultSettingsV1,
    candidate_container: Vec<u8>,
}

impl PreparedSettingsChangeV1 {
    /// Exact encrypted bytes to pass to the desktop atomic persistence transaction.
    #[must_use]
    pub fn candidate_container(&self) -> &[u8] {
        &self.candidate_container
    }
}

impl fmt::Debug for PreparedSettingsChangeV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PreparedSettingsChangeV1")
            .field("base_revision", &self.base_revision)
            .field("settings", &"[REDACTED]")
            .field("candidate_container", &"[REDACTED]")
            .finish()
    }
}

impl PreparedEntryDeletionV1 {
    /// Exact encrypted bytes to pass to the desktop atomic persistence transaction.
    #[must_use]
    pub fn candidate_container(&self) -> &[u8] {
        &self.candidate_container
    }
}

impl fmt::Debug for PreparedEntryDeletionV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PreparedEntryDeletionV1")
            .field("base_vault_id", &"[REDACTED]")
            .field("base_revision", &self.base_revision)
            .field("entry_id", &"[REDACTED]")
            .field("candidate_container", &"[REDACTED]")
            .finish()
    }
}

impl PreparedEntryModificationV1 {
    /// Exact encrypted bytes to pass to the desktop atomic persistence transaction.
    #[must_use]
    pub fn candidate_container(&self) -> &[u8] {
        &self.candidate_container
    }

    /// Revision that must still be current when the candidate is committed.
    #[must_use]
    pub const fn base_revision(&self) -> u64 {
        self.base_revision
    }
}

impl fmt::Debug for PreparedEntryModificationV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PreparedEntryModificationV1")
            .field("base_vault_id", &"[REDACTED]")
            .field("base_revision", &self.base_revision)
            .field("entry_id", &"[REDACTED]")
            .field("updated_at_unix_millis", &self.updated_at_unix_millis)
            .field("candidate_container", &"[REDACTED]")
            .finish()
    }
}

impl PreparedEntryCreationV1 {
    /// Exact encrypted bytes to pass to the desktop atomic persistence transaction.
    #[must_use]
    pub fn candidate_container(&self) -> &[u8] {
        &self.candidate_container
    }

    /// Revision that must still be current when the candidate is committed.
    #[must_use]
    pub const fn base_revision(&self) -> u64 {
        self.base_revision
    }
}

impl fmt::Debug for PreparedEntryCreationV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PreparedEntryCreationV1")
            .field("base_vault_id", &"[REDACTED]")
            .field("base_revision", &self.base_revision)
            .field("entry_id", &"[REDACTED]")
            .field("candidate_container", &"[REDACTED]")
            .finish()
    }
}

/// Failure while preparing an entry mutation from the unlocked root-key context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntryCreationPreparationError {
    /// No authenticated vault context exists.
    VaultLocked,
    /// The candidate violated a format, audit, or cryptographic invariant.
    Mutation(VaultMutationErrorV1),
}

/// Failure while installing a candidate after its encrypted bytes were atomically persisted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntryCreationCommitError {
    /// No authenticated vault context exists.
    VaultLocked,
    /// The application context changed after this candidate was prepared.
    StaleCandidate,
    /// The candidate failed same-root structured authentication.
    Authentication(StructuredVaultError),
    /// The candidate did not contain exactly the prepared new entry at the next revision.
    CandidateInvariantFailed,
}

/// Failure while preparing an entry modification from the unlocked root-key context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntryModificationPreparationError {
    /// No authenticated vault context exists.
    VaultLocked,
    /// Password history is enabled but the desktop did not supply fresh bounded identifiers.
    MissingHistoryIdentifiers,
    /// The candidate violated a format, audit, credential, or cryptographic invariant.
    Mutation(VaultMutationErrorV1),
}

/// Failure while installing a persisted entry-modification candidate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntryModificationCommitError {
    /// No authenticated vault context exists.
    VaultLocked,
    /// The application context changed after this candidate was prepared.
    StaleCandidate,
    /// The candidate failed same-root structured authentication.
    Authentication(StructuredVaultError),
    /// The candidate did not contain the same entry set at the next revision.
    CandidateInvariantFailed,
}

/// Failure while preparing an entry deletion from the unlocked root-key context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntryDeletionPreparationError {
    /// No authenticated vault context exists.
    VaultLocked,
    /// The user-supplied destructive confirmation did not exactly match the authenticated name.
    ConfirmationMismatch,
    /// The candidate violated a format, audit, credential, or cryptographic invariant.
    Mutation(VaultMutationErrorV1),
}

/// Failure while installing a persisted entry-deletion candidate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntryDeletionCommitError {
    /// No authenticated vault context exists.
    VaultLocked,
    /// The application context changed after this candidate was prepared.
    StaleCandidate,
    /// The candidate failed same-root structured authentication.
    Authentication(StructuredVaultError),
    /// The candidate retained the entry or did not advance exactly one revision.
    CandidateInvariantFailed,
}

/// Failure while preparing a settings mutation from the unlocked root-key context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SettingsChangePreparationError {
    /// No authenticated vault context exists.
    VaultLocked,
    /// The candidate violated a format, audit, or cryptographic invariant.
    Mutation(VaultMutationErrorV1),
}

/// Failure while installing a persisted settings candidate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SettingsChangeCommitError {
    /// No authenticated vault context exists.
    VaultLocked,
    /// The application context changed after this candidate was prepared.
    StaleCandidate,
    /// The candidate failed same-root structured authentication.
    Authentication(StructuredVaultError),
    /// The candidate did not contain the prepared settings at exactly the next revision.
    CandidateInvariantFailed,
}

impl UnlockedVaultSummary {
    /// Authenticated outer-container revision.
    #[must_use]
    pub const fn revision(self) -> u64 {
        self.revision
    }

    /// Number of entries in the authenticated canonical payload.
    #[must_use]
    pub const fn entry_count(self) -> usize {
        self.entry_count
    }
}

/// Successful unlock result. It deliberately contains no password, key, vault ID, or entry data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnlockReport {
    summary: UnlockedVaultSummary,
}

impl UnlockReport {
    /// Returns the authenticated non-secret vault summary.
    #[must_use]
    pub const fn summary(self) -> UnlockedVaultSummary {
        self.summary
    }
}

/// Failure while authenticating a container and creating the unique application session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VaultUnlockError {
    /// The service already owns an unlocked context; callers must lock before switching vaults.
    AlreadyUnlocked,
    /// Container, payload, or audit authentication failed.
    Authentication(StructuredVaultError),
    /// The authenticated vault does not match the identity bound by an auxiliary unlock method.
    VaultIdentityMismatch,
    /// A fresh unpredictable session identifier could not be created.
    SessionTransition(SessionTransitionError),
}

/// Failure while deriving an entry authorization request from authenticated metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntryLeaseError {
    /// No authenticated vault context exists.
    VaultLocked,
    /// The authenticated payload contains no such entry.
    EntryNotFound,
    /// Secondary authentication was requested for a standard entry.
    SecondaryPasswordNotRequired,
    /// The authenticated secondary descriptor could not be processed cryptographically.
    SecondaryKeyDerivation(CryptoError),
    /// The supplied secondary password did not authenticate the protected DEK wrapping.
    SecondaryAuthentication(EntryCryptographicError),
    /// The state machine rejected the bounded lease request.
    Lease(LeaseIssueError),
}

/// Failure while opening a current entry secret through an authorization lease.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntrySecretAccessError {
    /// No authenticated vault context exists.
    VaultLocked,
    /// The authenticated payload contains no such entry.
    EntryNotFound,
    /// The selected encrypted history snapshot does not exist for the entry.
    HistoryNotFound,
    /// The lease is absent, expired, bound to another entry, or does not allow this action.
    Authorization(AuthorizationError),
    /// A protected lease exists without its authenticated DEK; the invariant failed closed.
    ProtectedLeaseKeyMissing,
    /// The authenticated entry envelope could not be opened.
    EntryCryptographic(EntryCryptographicError),
}

/// Current text password returned only after a successful bounded lease authorization.
///
/// The contained buffers zeroize on drop and this type cannot be cloned or normally formatted.
pub struct AuthorizedEntrySecret {
    secret: EntrySecretV1,
}

impl AuthorizedEntrySecret {
    /// Current password bytes, guaranteed valid UTF-8 but not Unicode-normalized.
    #[must_use]
    pub const fn password(&self) -> &SecretBytes {
        self.secret.password()
    }

    /// Pending password awaiting confirmation, if present.
    #[must_use]
    pub const fn pending_password(&self) -> Option<&SecretBytes> {
        self.secret.pending_password()
    }
}

impl fmt::Debug for AuthorizedEntrySecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AuthorizedEntrySecret([REDACTED])")
    }
}

struct ProtectedLeaseKey {
    entry_id: EntryId,
    source: AuthorizationSource,
    entry_dek: SecretKey,
}

/// Unique owner of the authenticated vault context and its authorization state machine.
///
/// `unlock` borrows the master password only for authenticated opening. The password is never
/// stored here. While unlocked, the retained `OpenedStructuredVaultV1` owns the zeroizing root key
/// and authenticated payload. Every lock path drops that context and revokes all leases together.
pub struct VaultApplicationService<C, I> {
    session: VaultSession<C, I>,
    opened: Option<OpenedStructuredVaultV1>,
    protected_lease_keys: HashMap<LeaseId, ProtectedLeaseKey>,
}

impl<C, I> VaultApplicationService<C, I>
where
    C: MonotonicClock,
    I: OpaqueIdSource,
{
    /// Creates a service with no usable root key and a locked session.
    #[must_use]
    pub fn new(clock: C, ids: I, policy: AuthorizationPolicy) -> Self {
        Self {
            session: VaultSession::new(clock, ids, policy),
            opened: None,
            protected_lease_keys: HashMap::new(),
        }
    }

    /// Authenticates the entire vault and only then creates an unlocked session.
    ///
    /// Failed authentication or session-ID generation leaves the service fully locked and drops
    /// any partially opened key material before returning.
    pub fn unlock(
        &mut self,
        container: &[u8],
        master_password: &SecretBytes,
    ) -> Result<UnlockReport, VaultUnlockError> {
        self.unlock_with_expected_vault_id(container, master_password, None)
    }

    /// Authenticates a vault and requires an auxiliary credential's vault identity to match.
    pub fn unlock_matching_vault_id(
        &mut self,
        container: &[u8],
        master_password: &SecretBytes,
        expected_vault_id: VaultId,
    ) -> Result<UnlockReport, VaultUnlockError> {
        self.unlock_with_expected_vault_id(container, master_password, Some(expected_vault_id))
    }

    fn unlock_with_expected_vault_id(
        &mut self,
        container: &[u8],
        master_password: &SecretBytes,
        expected_vault_id: Option<VaultId>,
    ) -> Result<UnlockReport, VaultUnlockError> {
        if self.session.status() == SessionStatus::Unlocked
            || self.opened.is_some()
            || !self.protected_lease_keys.is_empty()
        {
            return Err(VaultUnlockError::AlreadyUnlocked);
        }

        let opened = open_structured_vault_v1(container, master_password)
            .map_err(VaultUnlockError::Authentication)?;
        if expected_vault_id.is_some_and(|expected| expected != opened.opened_vault().vault_id()) {
            return Err(VaultUnlockError::VaultIdentityMismatch);
        }
        let summary = summary_from_opened(&opened);
        self.session
            .complete_verified_unlock(VerifiedUnlock::after_authenticated_vault_open())
            .map_err(VaultUnlockError::SessionTransition)?;
        self.opened = Some(opened);
        Ok(UnlockReport { summary })
    }

    /// Returns the single source of truth for UI lock state.
    #[must_use]
    pub const fn status(&self) -> SessionStatus {
        self.session.status()
    }

    /// Returns a non-secret summary only while the authenticated context is retained.
    #[must_use]
    pub fn unlocked_summary(&self) -> Option<UnlockedVaultSummary> {
        self.opened.as_ref().map(summary_from_opened)
    }

    /// Copies the smallest entry view needed by the unlocked list.
    ///
    /// This method is intentionally unavailable while locked and never decrypts an entry secret.
    pub fn authenticated_entry_summaries(
        &self,
    ) -> Result<Vec<AuthenticatedEntrySummary>, AuthenticatedVaultViewError> {
        let opened = self
            .opened
            .as_ref()
            .ok_or(AuthenticatedVaultViewError::VaultLocked)?;
        Ok(opened
            .payload()
            .entries()
            .iter()
            .map(|entry| AuthenticatedEntrySummary {
                entry_id: entry.entry_id(),
                name: entry.name().to_owned(),
                username: entry.username().to_owned(),
                secondary_password_protected: matches!(
                    entry.protection(),
                    EntryProtectionDescriptorV1::SecondaryPassword(_)
                ),
                expires_at_unix_millis: entry.expires_at_unix_millis(),
                credential_file_name: entry.credential_file_name().map(str::to_owned),
            })
            .collect())
    }

    /// Copies password-free history metadata for one authenticated entry, newest first.
    pub fn authenticated_history_summaries(
        &self,
        entry_id: EntryId,
    ) -> Result<Vec<AuthenticatedHistorySummary>, AuthenticatedVaultViewError> {
        let opened = self
            .opened
            .as_ref()
            .ok_or(AuthenticatedVaultViewError::VaultLocked)?;
        let entry =
            find_entry(opened, entry_id).ok_or(AuthenticatedVaultViewError::EntryNotFound)?;
        let mut summaries: Vec<_> = entry
            .history_snapshots()
            .iter()
            .map(|snapshot| AuthenticatedHistorySummary {
                history_id: snapshot.history_id(),
                created_at_unix_millis: snapshot.created_at_unix_millis(),
                reason: snapshot.reason(),
            })
            .collect();
        summaries.sort_unstable_by_key(|summary| {
            core::cmp::Reverse((summary.created_at_unix_millis, summary.history_id))
        });
        Ok(summaries)
    }

    /// Copies password-free authenticated audit metadata, optionally filtered by entry name.
    pub fn authenticated_audit_event_summaries(
        &self,
        query: &str,
    ) -> Result<Vec<AuthenticatedAuditEventSummary>, AuthenticatedVaultViewError> {
        let opened = self
            .opened
            .as_ref()
            .ok_or(AuthenticatedVaultViewError::VaultLocked)?;
        if query.len() > MAX_AUDIT_NAME_LENGTH {
            return Err(AuthenticatedVaultViewError::SearchQueryTooLong);
        }
        let normalized_query = query.trim().to_lowercase();
        Ok(opened
            .payload()
            .audit_events()
            .iter()
            .rev()
            .filter(|event| {
                normalized_query.is_empty()
                    || event
                        .entry_name_snapshot()
                        .is_some_and(|name| name.to_lowercase().contains(&normalized_query))
            })
            .map(|event| AuthenticatedAuditEventSummary {
                sequence: event.sequence(),
                timestamp_unix_millis: event.timestamp_unix_millis(),
                event_type: event.event_type(),
                entry_name_snapshot: event.entry_name_snapshot().map(str::to_owned),
                changed_fields: event.changed_fields(),
            })
            .collect())
    }

    /// Copies authenticated non-secret settings only while the vault remains unlocked.
    pub fn authenticated_settings(&self) -> Result<VaultSettingsV1, AuthenticatedVaultViewError> {
        self.opened
            .as_ref()
            .map(|opened| opened.payload().settings())
            .ok_or(AuthenticatedVaultViewError::VaultLocked)
    }

    /// Resolves a protected-entry challenge from authenticated payload metadata.
    ///
    /// Callers use `SecondaryPasswordNotRequired` to select the standard lease path. This prevents
    /// an untrusted UI flag from relabelling a protected entry as standard.
    pub fn secondary_password_challenge(
        &self,
        entry_id: EntryId,
    ) -> Result<SecondaryPasswordChallenge, SecondaryPasswordChallengeError> {
        let opened = self
            .opened
            .as_ref()
            .ok_or(SecondaryPasswordChallengeError::VaultLocked)?;
        let entry =
            find_entry(opened, entry_id).ok_or(SecondaryPasswordChallengeError::EntryNotFound)?;
        let EntryProtectionDescriptorV1::SecondaryPassword(descriptor) = entry.protection() else {
            return Err(SecondaryPasswordChallengeError::SecondaryPasswordNotRequired);
        };
        Ok(SecondaryPasswordChallenge {
            entry_id,
            name: entry.name().to_owned(),
            hint: descriptor.hint().to_owned(),
        })
    }

    /// Prepares an encrypted entry and password-free audit event from the unlocked root context.
    ///
    /// The master password is neither accepted nor retained by this path. The application remains
    /// on its old revision until [`Self::commit_persisted_entry_creation`] consumes the candidate.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_entry_creation<R>(
        &self,
        current_container: &[u8],
        entry_id: EntryId,
        timestamp_unix_millis: u64,
        metadata: EntryMetadataV1,
        secret: EntrySecretV1,
        protection: NewEntryProtectionV1,
        audit_event_id: AuditEventId,
        random: &mut R,
    ) -> Result<PreparedEntryCreationV1, EntryCreationPreparationError>
    where
        R: CryptographicRandomSource,
    {
        let opened = self
            .opened
            .as_ref()
            .ok_or(EntryCreationPreparationError::VaultLocked)?;
        let candidate_container = prepare_create_entry_from_authenticated_open_v1(
            current_container,
            opened,
            entry_id,
            timestamp_unix_millis,
            metadata,
            secret,
            protection,
            audit_event_id,
            random,
        )
        .map_err(EntryCreationPreparationError::Mutation)?;
        Ok(PreparedEntryCreationV1 {
            base_vault_id: opened.opened_vault().vault_id(),
            base_revision: opened.opened_vault().revision(),
            entry_id,
            candidate_container,
        })
    }

    /// Installs a prepared candidate only after the desktop layer has persisted its exact bytes.
    pub fn commit_persisted_entry_creation(
        &mut self,
        prepared: PreparedEntryCreationV1,
    ) -> Result<UnlockedVaultSummary, EntryCreationCommitError> {
        let current = self
            .opened
            .as_ref()
            .ok_or(EntryCreationCommitError::VaultLocked)?;
        if current.opened_vault().vault_id() != prepared.base_vault_id
            || current.opened_vault().revision() != prepared.base_revision
        {
            return Err(EntryCreationCommitError::StaleCandidate);
        }
        let expected_revision = prepared
            .base_revision
            .checked_add(1)
            .ok_or(EntryCreationCommitError::CandidateInvariantFailed)?;
        let expected_entry_count = current
            .payload()
            .entries()
            .len()
            .checked_add(1)
            .ok_or(EntryCreationCommitError::CandidateInvariantFailed)?;
        let candidate = open_structured_vault_with_authenticated_root_v1(
            &prepared.candidate_container,
            current,
        )
        .map_err(EntryCreationCommitError::Authentication)?;
        if candidate.opened_vault().revision() != expected_revision
            || candidate.payload().entries().len() != expected_entry_count
            || find_entry(&candidate, prepared.entry_id).is_none()
        {
            return Err(EntryCreationCommitError::CandidateInvariantFailed);
        }
        let summary = summary_from_opened(&candidate);
        self.opened = Some(candidate);
        Ok(summary)
    }

    /// Prepares a metadata and optional password modification from the authenticated root context.
    ///
    /// URL, notes, tags, and protection mode are preserved from authenticated entry metadata. The
    /// optional secondary password is consumed only by the existing protected-entry transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_entry_modification<R>(
        &self,
        current_container: &[u8],
        entry_id: EntryId,
        timestamp_unix_millis: u64,
        name: String,
        username: String,
        expiry_update: Option<Option<u64>>,
        credential_file_name_update: Option<Option<String>>,
        replacement_secret: Option<EntrySecretV1>,
        secondary_password: Option<SecretBytes>,
        audit_event_id: AuditEventId,
        history_identifiers: Option<(HistoryId, AuditEventId)>,
        random: &mut R,
    ) -> Result<PreparedEntryModificationV1, EntryModificationPreparationError>
    where
        R: CryptographicRandomSource,
    {
        let opened = self
            .opened
            .as_ref()
            .ok_or(EntryModificationPreparationError::VaultLocked)?;
        let entry = find_entry(opened, entry_id).ok_or(
            EntryModificationPreparationError::Mutation(VaultMutationErrorV1::EntryNotFound),
        )?;
        let mut metadata = EntryMetadataV1::new(
            name,
            username,
            entry.url_text().to_owned(),
            entry.notes().to_owned(),
            entry.tags().to_vec(),
        )
        .map_err(|error| {
            EntryModificationPreparationError::Mutation(VaultMutationErrorV1::Payload(error))
        })?;
        if let Some(expires_at_unix_millis) = expiry_update {
            metadata
                .set_expires_at_unix_millis(expires_at_unix_millis)
                .map_err(|error| {
                    EntryModificationPreparationError::Mutation(VaultMutationErrorV1::Payload(
                        error,
                    ))
                })?;
        }
        if let Some(credential_file_name) = credential_file_name_update {
            metadata
                .set_credential_file_name(credential_file_name)
                .map_err(|error| {
                    EntryModificationPreparationError::Mutation(VaultMutationErrorV1::Payload(
                        error,
                    ))
                })?;
        }
        let credential = match secondary_password {
            Some(password) => EntryModificationCredentialV1::SecondaryPassword(password),
            None => EntryModificationCredentialV1::Standard,
        };
        let replacement = match replacement_secret {
            None => None,
            Some(secret) => match opened.payload().settings().history_policy() {
                PasswordHistoryPolicyV1::Disabled => Some(PasswordReplacementV1::new(
                    secret,
                    None,
                    HistoryReasonV1::ManualChange,
                    None,
                )),
                policy @ PasswordHistoryPolicyV1::Enabled { .. } => {
                    let (history_id, prune_audit_event_id) = history_identifiers
                        .ok_or(EntryModificationPreparationError::MissingHistoryIdentifiers)?;
                    Some(PasswordReplacementV1::new(
                        secret,
                        Some(history_id),
                        HistoryReasonV1::ManualChange,
                        history_policy_will_prune(
                            entry.history_snapshots(),
                            policy,
                            timestamp_unix_millis,
                            None,
                        )
                        .then_some(prune_audit_event_id),
                    ))
                }
            },
        };
        let candidate_container = prepare_modify_entry_from_authenticated_open_v1(
            current_container,
            opened,
            entry_id,
            timestamp_unix_millis,
            metadata,
            replacement,
            credential,
            audit_event_id,
            random,
        )
        .map_err(EntryModificationPreparationError::Mutation)?;
        Ok(PreparedEntryModificationV1 {
            base_vault_id: opened.opened_vault().vault_id(),
            base_revision: opened.opened_vault().revision(),
            entry_id,
            updated_at_unix_millis: timestamp_unix_millis,
            candidate_container,
        })
    }

    /// Prepares authenticated removal of one or all password-history snapshots.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_history_prune<R>(
        &self,
        current_container: &[u8],
        entry_id: EntryId,
        selection: HistoryPruneSelectionV1,
        secondary_password: Option<SecretBytes>,
        timestamp_unix_millis: u64,
        audit_event_id: AuditEventId,
        random: &mut R,
    ) -> Result<PreparedEntryModificationV1, EntryModificationPreparationError>
    where
        R: CryptographicRandomSource,
    {
        let opened = self
            .opened
            .as_ref()
            .ok_or(EntryModificationPreparationError::VaultLocked)?;
        let credential = secondary_password.map_or(
            EntryModificationCredentialV1::Standard,
            EntryModificationCredentialV1::SecondaryPassword,
        );
        let candidate_container = prepare_prune_entry_history_from_authenticated_open_v1(
            current_container,
            opened,
            entry_id,
            selection,
            credential,
            timestamp_unix_millis,
            audit_event_id,
            random,
        )
        .map_err(EntryModificationPreparationError::Mutation)?;
        Ok(PreparedEntryModificationV1 {
            base_vault_id: opened.opened_vault().vault_id(),
            base_revision: opened.opened_vault().revision(),
            entry_id,
            updated_at_unix_millis: timestamp_unix_millis,
            candidate_container,
        })
    }

    /// Prepares restoration of one history snapshot as the current password.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_history_restore<R>(
        &self,
        current_container: &[u8],
        entry_id: EntryId,
        selected_history_id: HistoryId,
        secondary_password: Option<SecretBytes>,
        timestamp_unix_millis: u64,
        audit_event_id: AuditEventId,
        history_identifiers: Option<(HistoryId, AuditEventId)>,
        random: &mut R,
    ) -> Result<PreparedEntryModificationV1, EntryModificationPreparationError>
    where
        R: CryptographicRandomSource,
    {
        let opened = self
            .opened
            .as_ref()
            .ok_or(EntryModificationPreparationError::VaultLocked)?;
        let entry = find_entry(opened, entry_id).ok_or(
            EntryModificationPreparationError::Mutation(VaultMutationErrorV1::EntryNotFound),
        )?;
        let (replacement_history_id, prune_audit_event_id) =
            match opened.payload().settings().history_policy() {
                PasswordHistoryPolicyV1::Disabled => (None, None),
                policy @ PasswordHistoryPolicyV1::Enabled { .. } => {
                    let (history_id, prune_audit_event_id) = history_identifiers
                        .ok_or(EntryModificationPreparationError::MissingHistoryIdentifiers)?;
                    (
                        Some(history_id),
                        history_policy_will_prune(
                            entry.history_snapshots(),
                            policy,
                            timestamp_unix_millis,
                            Some(selected_history_id),
                        )
                        .then_some(prune_audit_event_id),
                    )
                }
            };
        let credential = secondary_password.map_or(
            EntryModificationCredentialV1::Standard,
            EntryModificationCredentialV1::SecondaryPassword,
        );
        let candidate_container = prepare_restore_entry_history_from_authenticated_open_v1(
            current_container,
            opened,
            entry_id,
            selected_history_id,
            replacement_history_id,
            credential,
            timestamp_unix_millis,
            audit_event_id,
            prune_audit_event_id,
            random,
        )
        .map_err(EntryModificationPreparationError::Mutation)?;
        Ok(PreparedEntryModificationV1 {
            base_vault_id: opened.opened_vault().vault_id(),
            base_revision: opened.opened_vault().revision(),
            entry_id,
            updated_at_unix_millis: timestamp_unix_millis,
            candidate_container,
        })
    }

    /// Installs an exact persisted modification candidate and revokes all prior entry leases.
    pub fn commit_persisted_entry_modification(
        &mut self,
        prepared: PreparedEntryModificationV1,
    ) -> Result<UnlockedVaultSummary, EntryModificationCommitError> {
        let current = self
            .opened
            .as_ref()
            .ok_or(EntryModificationCommitError::VaultLocked)?;
        if current.opened_vault().vault_id() != prepared.base_vault_id
            || current.opened_vault().revision() != prepared.base_revision
        {
            return Err(EntryModificationCommitError::StaleCandidate);
        }
        let expected_revision = prepared
            .base_revision
            .checked_add(1)
            .ok_or(EntryModificationCommitError::CandidateInvariantFailed)?;
        let expected_entry_count = current.payload().entries().len();
        let candidate = open_structured_vault_with_authenticated_root_v1(
            &prepared.candidate_container,
            current,
        )
        .map_err(EntryModificationCommitError::Authentication)?;
        let modified_entry = find_entry(&candidate, prepared.entry_id)
            .ok_or(EntryModificationCommitError::CandidateInvariantFailed)?;
        if candidate.opened_vault().revision() != expected_revision
            || candidate.payload().entries().len() != expected_entry_count
            || modified_entry.updated_at_unix_millis() != prepared.updated_at_unix_millis
        {
            return Err(EntryModificationCommitError::CandidateInvariantFailed);
        }
        let summary = summary_from_opened(&candidate);
        let _revoked = self.revoke_entry(prepared.entry_id);
        self.opened = Some(candidate);
        Ok(summary)
    }

    /// Prepares a cryptographic deletion from the authenticated root context. Protected entries
    /// require their current secondary password before their DEK and ciphertexts can be removed.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_entry_deletion<R>(
        &self,
        current_container: &[u8],
        entry_id: EntryId,
        confirmation_name: &str,
        timestamp_unix_millis: u64,
        secondary_password: Option<SecretBytes>,
        audit_event_id: AuditEventId,
        random: &mut R,
    ) -> Result<PreparedEntryDeletionV1, EntryDeletionPreparationError>
    where
        R: CryptographicRandomSource,
    {
        let opened = self
            .opened
            .as_ref()
            .ok_or(EntryDeletionPreparationError::VaultLocked)?;
        let entry = find_entry(opened, entry_id).ok_or(EntryDeletionPreparationError::Mutation(
            VaultMutationErrorV1::EntryNotFound,
        ))?;
        if entry.name() != confirmation_name {
            return Err(EntryDeletionPreparationError::ConfirmationMismatch);
        }
        let credential = match secondary_password {
            Some(password) => EntryModificationCredentialV1::SecondaryPassword(password),
            None => EntryModificationCredentialV1::Standard,
        };
        let candidate_container = prepare_delete_entry_from_authenticated_open_v1(
            current_container,
            opened,
            entry_id,
            timestamp_unix_millis,
            credential,
            audit_event_id,
            random,
        )
        .map_err(EntryDeletionPreparationError::Mutation)?;
        Ok(PreparedEntryDeletionV1 {
            base_vault_id: opened.opened_vault().vault_id(),
            base_revision: opened.opened_vault().revision(),
            entry_id,
            candidate_container,
        })
    }

    /// Installs an exact persisted deletion candidate and revokes all prior entry leases.
    pub fn commit_persisted_entry_deletion(
        &mut self,
        prepared: PreparedEntryDeletionV1,
    ) -> Result<UnlockedVaultSummary, EntryDeletionCommitError> {
        let current = self
            .opened
            .as_ref()
            .ok_or(EntryDeletionCommitError::VaultLocked)?;
        if current.opened_vault().vault_id() != prepared.base_vault_id
            || current.opened_vault().revision() != prepared.base_revision
        {
            return Err(EntryDeletionCommitError::StaleCandidate);
        }
        let expected_revision = prepared
            .base_revision
            .checked_add(1)
            .ok_or(EntryDeletionCommitError::CandidateInvariantFailed)?;
        let expected_entry_count = current
            .payload()
            .entries()
            .len()
            .checked_sub(1)
            .ok_or(EntryDeletionCommitError::CandidateInvariantFailed)?;
        let candidate = open_structured_vault_with_authenticated_root_v1(
            &prepared.candidate_container,
            current,
        )
        .map_err(EntryDeletionCommitError::Authentication)?;
        if candidate.opened_vault().revision() != expected_revision
            || candidate.payload().entries().len() != expected_entry_count
            || find_entry(&candidate, prepared.entry_id).is_some()
        {
            return Err(EntryDeletionCommitError::CandidateInvariantFailed);
        }
        let summary = summary_from_opened(&candidate);
        let _revoked = self.revoke_entry(prepared.entry_id);
        self.opened = Some(candidate);
        Ok(summary)
    }

    /// Prepares an encrypted settings revision without retaining or requesting the master password.
    pub fn prepare_settings_change<R>(
        &self,
        current_container: &[u8],
        new_settings: VaultSettingsV1,
        timestamp_unix_millis: u64,
        audit_event_id: AuditEventId,
        random: &mut R,
    ) -> Result<PreparedSettingsChangeV1, SettingsChangePreparationError>
    where
        R: CryptographicRandomSource,
    {
        let opened = self
            .opened
            .as_ref()
            .ok_or(SettingsChangePreparationError::VaultLocked)?;
        let candidate_container = prepare_change_settings_from_authenticated_open_v1(
            current_container,
            opened,
            new_settings,
            timestamp_unix_millis,
            audit_event_id,
            random,
        )
        .map_err(SettingsChangePreparationError::Mutation)?;
        Ok(PreparedSettingsChangeV1 {
            base_vault_id: opened.opened_vault().vault_id(),
            base_revision: opened.opened_vault().revision(),
            new_settings,
            candidate_container,
        })
    }

    /// Installs an exact persisted settings candidate into the live authenticated context.
    pub fn commit_persisted_settings_change(
        &mut self,
        prepared: PreparedSettingsChangeV1,
    ) -> Result<UnlockedVaultSummary, SettingsChangeCommitError> {
        let current = self
            .opened
            .as_ref()
            .ok_or(SettingsChangeCommitError::VaultLocked)?;
        if current.opened_vault().vault_id() != prepared.base_vault_id
            || current.opened_vault().revision() != prepared.base_revision
        {
            return Err(SettingsChangeCommitError::StaleCandidate);
        }
        let expected_revision = prepared
            .base_revision
            .checked_add(1)
            .ok_or(SettingsChangeCommitError::CandidateInvariantFailed)?;
        let expected_entry_count = current.payload().entries().len();
        let candidate = open_structured_vault_with_authenticated_root_v1(
            &prepared.candidate_container,
            current,
        )
        .map_err(SettingsChangeCommitError::Authentication)?;
        if candidate.opened_vault().revision() != expected_revision
            || candidate.payload().entries().len() != expected_entry_count
            || candidate.payload().settings() != prepared.new_settings
        {
            return Err(SettingsChangeCommitError::CandidateInvariantFailed);
        }
        let summary = summary_from_opened(&candidate);
        self.opened = Some(candidate);
        Ok(summary)
    }

    /// Returns the authenticated clipboard-clear policy only while the vault remains unlocked.
    #[must_use]
    pub fn clipboard_clear_timeout(&self) -> Option<Duration> {
        self.opened.as_ref().map(|opened| {
            Duration::from_secs(u64::from(
                opened.payload().settings().clipboard_clear_seconds(),
            ))
        })
    }

    /// Issues a lease after looking up the entry's protection in authenticated payload metadata.
    ///
    /// The caller supplies only the opaque entry ID and requested action bounds. It cannot relabel
    /// a secondary-protected entry as standard.
    pub fn issue_entry_lease(
        &mut self,
        entry_id: EntryId,
        actions: AllowedActions,
        source: AuthorizationSource,
        lifetime: Duration,
        lease_use: LeaseUse,
    ) -> Result<LeaseGrant, EntryLeaseError> {
        let opened = self.opened.as_ref().ok_or(EntryLeaseError::VaultLocked)?;
        let entry = find_entry(opened, entry_id).ok_or(EntryLeaseError::EntryNotFound)?;
        let protection = match entry.protection() {
            EntryProtectionDescriptorV1::Standard => EntryProtection::Standard,
            EntryProtectionDescriptorV1::SecondaryPassword(_) => EntryProtection::SecondaryPassword,
        };
        let target = EntryAuthorizationTarget::from_authenticated_metadata(entry_id, protection);
        self.session
            .issue_lease(LeaseRequest::new(
                target, actions, source, lifetime, lease_use,
            ))
            .map_err(EntryLeaseError::Lease)
    }

    /// Authenticates a protected entry and retains its DEK only for the resulting bounded lease.
    ///
    /// The secondary password is borrowed for Argon2id and is never stored. Wrong passwords are
    /// rejected by authenticated DEK opening; no separate verifier exists.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_secondary_authenticated_entry_lease(
        &mut self,
        entry_id: EntryId,
        secondary_password: &SecretBytes,
        actions: AllowedActions,
        source: AuthorizationSource,
        lifetime: Duration,
        lease_use: LeaseUse,
    ) -> Result<LeaseGrant, EntryLeaseError> {
        let opened = self.opened.as_ref().ok_or(EntryLeaseError::VaultLocked)?;
        let entry = find_entry(opened, entry_id).ok_or(EntryLeaseError::EntryNotFound)?;
        let EntryProtectionDescriptorV1::SecondaryPassword(descriptor) = entry.protection() else {
            return Err(EntryLeaseError::SecondaryPasswordNotRequired);
        };
        let secondary_key = derive_secondary_password_key(
            secondary_password,
            descriptor.kdf_salt(),
            descriptor.kdf_parameters(),
        )
        .map_err(EntryLeaseError::SecondaryKeyDerivation)?;
        let entry_dek = open_protected_entry_dek_v1(
            opened.opened_vault().root_key(),
            &secondary_key,
            opened.opened_vault().vault_id(),
            entry_id,
            entry.wrapped_dek(),
        )
        .map_err(EntryLeaseError::SecondaryAuthentication)?;
        let target = EntryAuthorizationTarget::from_authenticated_metadata(
            entry_id,
            EntryProtection::SecondaryPassword,
        );
        let verified = VerifiedSecondaryAuthorization::after_authenticated_dek_open(entry_id);
        let grant = self
            .session
            .issue_verified_secondary_lease(
                LeaseRequest::new(target, actions, source, lifetime, lease_use),
                verified,
            )
            .map_err(EntryLeaseError::Lease)?;
        let previous = self.protected_lease_keys.insert(
            grant.lease_id(),
            ProtectedLeaseKey {
                entry_id,
                source,
                entry_dek,
            },
        );
        if previous.is_some() {
            let _revoked = self.session.revoke_entry(entry_id);
            self.protected_lease_keys
                .retain(|_, retained| retained.entry_id != entry_id);
            return Err(EntryLeaseError::Lease(LeaseIssueError::DuplicateLeaseId));
        }
        Ok(grant)
    }

    /// Authorizes one action and opens the current entry secret on demand.
    ///
    /// Standard entries unwrap their DEK from the retained vault root. Protected entries use only
    /// the DEK attached to a successfully secondary-authenticated lease. A cryptographic failure
    /// revokes all leases and retained DEKs for that entry.
    pub fn open_entry_secret_with_lease(
        &mut self,
        lease_id: LeaseId,
        entry_id: EntryId,
        action: AuthorizationAction,
    ) -> Result<AuthorizedEntrySecret, EntrySecretAccessError> {
        let opened = self
            .opened
            .as_ref()
            .ok_or(EntrySecretAccessError::VaultLocked)?;
        let entry = find_entry(opened, entry_id).ok_or(EntrySecretAccessError::EntryNotFound)?;
        let is_protected = matches!(
            entry.protection(),
            EntryProtectionDescriptorV1::SecondaryPassword(_)
        );
        if let Err(error) = self.session.authorize_action(lease_id, entry_id, action) {
            if !self.session.contains_lease(lease_id) {
                self.protected_lease_keys.remove(&lease_id);
            }
            return Err(EntrySecretAccessError::Authorization(error));
        }
        if is_protected
            && self
                .protected_lease_keys
                .get(&lease_id)
                .is_none_or(|retained| retained.entry_id != entry_id)
        {
            let _revoked = self.session.revoke_entry(entry_id);
            self.protected_lease_keys
                .retain(|_, retained| retained.entry_id != entry_id);
            return Err(EntrySecretAccessError::ProtectedLeaseKeyMissing);
        }

        let opened = self
            .opened
            .as_ref()
            .ok_or(EntrySecretAccessError::VaultLocked)?;
        let entry = find_entry(opened, entry_id).ok_or(EntrySecretAccessError::EntryNotFound)?;
        let secret = match entry.protection() {
            EntryProtectionDescriptorV1::Standard => open_standard_entry_dek_v1(
                opened.opened_vault().root_key(),
                opened.opened_vault().vault_id(),
                entry_id,
                entry.wrapped_dek(),
            )
            .map_err(EntrySecretAccessError::EntryCryptographic)
            .and_then(|entry_dek| {
                open_current_entry_secret_v1(
                    &entry_dek,
                    opened.opened_vault().vault_id(),
                    entry_id,
                    entry.secret_blob(),
                )
                .map_err(EntrySecretAccessError::EntryCryptographic)
            }),
            EntryProtectionDescriptorV1::SecondaryPassword(_) => self
                .protected_lease_keys
                .get(&lease_id)
                .ok_or(EntrySecretAccessError::ProtectedLeaseKeyMissing)
                .and_then(|retained| {
                    open_current_entry_secret_v1(
                        &retained.entry_dek,
                        opened.opened_vault().vault_id(),
                        entry_id,
                        entry.secret_blob(),
                    )
                    .map_err(EntrySecretAccessError::EntryCryptographic)
                }),
        };
        if !self.session.contains_lease(lease_id) {
            self.protected_lease_keys.remove(&lease_id);
        }
        match secret {
            Ok(secret) => Ok(AuthorizedEntrySecret { secret }),
            Err(error) => {
                let _revoked = self.session.revoke_entry(entry_id);
                self.protected_lease_keys
                    .retain(|_, retained| retained.entry_id != entry_id);
                Err(error)
            }
        }
    }

    /// Authorizes reveal and opens one historical entry secret on demand.
    pub fn open_history_secret_with_lease(
        &mut self,
        lease_id: LeaseId,
        entry_id: EntryId,
        history_id: HistoryId,
    ) -> Result<AuthorizedEntrySecret, EntrySecretAccessError> {
        let opened = self
            .opened
            .as_ref()
            .ok_or(EntrySecretAccessError::VaultLocked)?;
        let entry = find_entry(opened, entry_id).ok_or(EntrySecretAccessError::EntryNotFound)?;
        if !entry
            .history_snapshots()
            .iter()
            .any(|snapshot| snapshot.history_id() == history_id)
        {
            return Err(EntrySecretAccessError::HistoryNotFound);
        }
        let is_protected = matches!(
            entry.protection(),
            EntryProtectionDescriptorV1::SecondaryPassword(_)
        );
        if let Err(error) =
            self.session
                .authorize_action(lease_id, entry_id, AuthorizationAction::Reveal)
        {
            if !self.session.contains_lease(lease_id) {
                self.protected_lease_keys.remove(&lease_id);
            }
            return Err(EntrySecretAccessError::Authorization(error));
        }
        if is_protected
            && self
                .protected_lease_keys
                .get(&lease_id)
                .is_none_or(|retained| retained.entry_id != entry_id)
        {
            let _revoked = self.session.revoke_entry(entry_id);
            self.protected_lease_keys
                .retain(|_, retained| retained.entry_id != entry_id);
            return Err(EntrySecretAccessError::ProtectedLeaseKeyMissing);
        }

        let opened = self
            .opened
            .as_ref()
            .ok_or(EntrySecretAccessError::VaultLocked)?;
        let entry = find_entry(opened, entry_id).ok_or(EntrySecretAccessError::EntryNotFound)?;
        let snapshot = entry
            .history_snapshots()
            .iter()
            .find(|snapshot| snapshot.history_id() == history_id)
            .ok_or(EntrySecretAccessError::HistoryNotFound)?;
        let secret = match entry.protection() {
            EntryProtectionDescriptorV1::Standard => open_standard_entry_dek_v1(
                opened.opened_vault().root_key(),
                opened.opened_vault().vault_id(),
                entry_id,
                entry.wrapped_dek(),
            )
            .map_err(EntrySecretAccessError::EntryCryptographic)
            .and_then(|entry_dek| {
                open_history_entry_secret_v1(
                    &entry_dek,
                    opened.opened_vault().vault_id(),
                    entry_id,
                    snapshot,
                )
                .map_err(EntrySecretAccessError::EntryCryptographic)
            }),
            EntryProtectionDescriptorV1::SecondaryPassword(_) => self
                .protected_lease_keys
                .get(&lease_id)
                .ok_or(EntrySecretAccessError::ProtectedLeaseKeyMissing)
                .and_then(|retained| {
                    open_history_entry_secret_v1(
                        &retained.entry_dek,
                        opened.opened_vault().vault_id(),
                        entry_id,
                        snapshot,
                    )
                    .map_err(EntrySecretAccessError::EntryCryptographic)
                }),
        };
        if !self.session.contains_lease(lease_id) {
            self.protected_lease_keys.remove(&lease_id);
        }
        match secret {
            Ok(secret) => Ok(AuthorizedEntrySecret { secret }),
            Err(error) => {
                let _revoked = self.session.revoke_entry(entry_id);
                self.protected_lease_keys
                    .retain(|_, retained| retained.entry_id != entry_id);
                Err(error)
            }
        }
    }

    /// Authorizes a concrete operation through the session state machine.
    pub fn authorize_action(
        &mut self,
        lease_id: LeaseId,
        entry_id: EntryId,
        action: AuthorizationAction,
    ) -> Result<(), AuthorizationError> {
        let result = self.session.authorize_action(lease_id, entry_id, action);
        if !self.session.contains_lease(lease_id) {
            self.protected_lease_keys.remove(&lease_id);
        }
        result
    }

    /// Revokes every lease created by one UI surface, for example when the quick panel loses focus.
    #[must_use]
    pub fn revoke_source(&mut self, source: AuthorizationSource) -> usize {
        let revoked = self.session.revoke_source(source);
        self.protected_lease_keys
            .retain(|_, retained| retained.source != source);
        revoked
    }

    /// Revokes every lease tied to an entry after a successful modification or deletion.
    #[must_use]
    pub fn revoke_entry(&mut self, entry_id: EntryId) -> usize {
        let revoked = self.session.revoke_entry(entry_id);
        self.protected_lease_keys
            .retain(|_, retained| retained.entry_id != entry_id);
        revoked
    }

    /// Removes expired leases and returns the number still active.
    pub fn active_lease_count(&mut self) -> usize {
        let active = self.session.active_lease_count();
        self.protected_lease_keys
            .retain(|lease_id, _| self.session.contains_lease(*lease_id));
        active
    }

    /// Locks the session, revokes every lease, and releases the authenticated root-key context.
    #[must_use]
    pub fn lock(&mut self, reason: LockReason) -> LockReport {
        let report = self.session.lock(reason);
        self.protected_lease_keys.clear();
        self.opened = None;
        report
    }

    /// Returns the most recent event that requested a lock.
    #[must_use]
    pub const fn last_lock_reason(&self) -> Option<LockReason> {
        self.session.last_lock_reason()
    }
}

impl<C, I> SecurityEventLockTarget for VaultApplicationService<C, I>
where
    C: MonotonicClock,
    I: OpaqueIdSource,
{
    fn lock_for_security_event(&mut self, reason: LockReason) {
        let _report = self.lock(reason);
    }
}

impl<C, I> fmt::Debug for VaultApplicationService<C, I>
where
    C: MonotonicClock,
    I: OpaqueIdSource,
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VaultApplicationService")
            .field("status", &self.status())
            .field(
                "authenticated_vault",
                &self.opened.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "protected_lease_keys",
                &if self.protected_lease_keys.is_empty() {
                    "empty"
                } else {
                    "[REDACTED]"
                },
            )
            .finish_non_exhaustive()
    }
}

fn history_policy_will_prune(
    histories: &[mmp_vault::EncryptedHistoryV1],
    policy: PasswordHistoryPolicyV1,
    now_unix_millis: u64,
    excluded_history_id: Option<HistoryId>,
) -> bool {
    const MILLIS_PER_DAY: u64 = 86_400_000;
    let PasswordHistoryPolicyV1::Enabled {
        max_versions,
        max_age_days,
    } = policy
    else {
        return false;
    };
    let retained_count = histories
        .iter()
        .filter(|snapshot| Some(snapshot.history_id()) != excluded_history_id)
        .count();
    if retained_count.saturating_add(1) > usize::from(max_versions) {
        return true;
    }
    if max_age_days == 0 {
        return false;
    }
    let cutoff =
        now_unix_millis.saturating_sub(u64::from(max_age_days).saturating_mul(MILLIS_PER_DAY));
    histories
        .iter()
        .filter(|snapshot| Some(snapshot.history_id()) != excluded_history_id)
        .any(|snapshot| snapshot.created_at_unix_millis() < cutoff)
}

fn summary_from_opened(opened: &OpenedStructuredVaultV1) -> UnlockedVaultSummary {
    UnlockedVaultSummary {
        revision: opened.opened_vault().revision(),
        entry_count: opened.payload().entries().len(),
    }
}

fn find_entry(opened: &OpenedStructuredVaultV1, entry_id: EntryId) -> Option<&EncryptedEntryV1> {
    let entries = opened.payload().entries();
    entries
        .binary_search_by_key(&entry_id, EncryptedEntryV1::entry_id)
        .ok()
        .map(|index| &entries[index])
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::rc::Rc;
    use std::sync::OnceLock;

    use mmp_crypto::{KDF_MIN_ITERATIONS, KDF_MIN_MEMORY_KIB, KdfParameters, SecretBytes};
    use mmp_domain::{
        AllowedActions, AuditEventId, AuthorizationAction, AuthorizationSource,
        CryptographicRandomError, CryptographicRandomSource, EntryId, HistoryId, LeaseId, LeaseUse,
        LockReason, MonotonicTime, OpaqueIdGenerationError, OpaqueIdSource,
        SecurityEventLockTarget, SessionId, SessionStatus,
    };
    use mmp_vault::{
        AuditChangedFieldsV1, AuditEventTypeV1, EntryMetadataV1, EntrySecretV1,
        HistoryPruneSelectionV1, HistoryReasonV1, NewEntryProtectionV1, PasswordHistoryPolicyV1,
        ThemeModeV1, VaultPayloadV1, VaultSettingsV1, create_structured_vault_v1,
        prepare_create_entry_v1,
    };

    use super::{
        AuthenticatedVaultViewError, EntryCreationCommitError, EntryDeletionPreparationError,
        EntryLeaseError, EntrySecretAccessError, SecondaryPasswordChallengeError,
        VaultApplicationService, VaultUnlockError, find_entry,
    };
    use crate::{
        AuthorizationError, AuthorizationPolicy, LeaseIssueError, MonotonicClock,
        SessionTransitionError,
    };

    const MASTER_PASSWORD: &str = "public synthetic master";
    const SECONDARY_PASSWORD: &str = "public synthetic secondary";

    struct SyntheticRandom(u8);

    impl CryptographicRandomSource for SyntheticRandom {
        fn fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), CryptographicRandomError> {
            destination.fill(self.0);
            self.0 = self.0.wrapping_add(1);
            Ok(())
        }
    }

    #[derive(Debug)]
    struct FixedClock;

    impl MonotonicClock for FixedClock {
        fn now(&self) -> MonotonicTime {
            MonotonicTime::from_millis(1_000)
        }
    }

    #[derive(Clone, Debug)]
    struct AdjustableClock {
        milliseconds: Rc<Cell<u64>>,
    }

    impl AdjustableClock {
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

    impl MonotonicClock for AdjustableClock {
        fn now(&self) -> MonotonicTime {
            MonotonicTime::from_millis(self.milliseconds.get())
        }
    }

    #[derive(Debug)]
    struct TestIds {
        fail_session: bool,
        next_session: u128,
        next_lease: u128,
    }

    impl TestIds {
        const fn working() -> Self {
            Self {
                fail_session: false,
                next_session: 1,
                next_lease: 100,
            }
        }

        const fn failing_session() -> Self {
            Self {
                fail_session: true,
                next_session: 1,
                next_lease: 100,
            }
        }
    }

    impl OpaqueIdSource for TestIds {
        fn next_session_id(&mut self) -> Result<SessionId, OpaqueIdGenerationError> {
            if self.fail_session {
                return Err(OpaqueIdGenerationError::SourceUnavailable);
            }
            let id = SessionId::from_u128(self.next_session);
            self.next_session = self.next_session.saturating_add(1);
            Ok(id)
        }

        fn next_lease_id(&mut self) -> Result<LeaseId, OpaqueIdGenerationError> {
            let id = LeaseId::from_u128(self.next_lease);
            self.next_lease = self.next_lease.saturating_add(1);
            Ok(id)
        }
    }

    type TestApplication = VaultApplicationService<FixedClock, TestIds>;

    fn application(ids: TestIds) -> TestApplication {
        VaultApplicationService::new(FixedClock, ids, AuthorizationPolicy::default())
    }

    fn minimum_parameters() -> KdfParameters {
        KdfParameters::new(KDF_MIN_MEMORY_KIB, KDF_MIN_ITERATIONS, 1)
            .unwrap_or_else(|error| panic!("test KDF parameters rejected: {error:?}"))
    }

    fn metadata(name: &str) -> EntryMetadataV1 {
        EntryMetadataV1::new(
            name.to_owned(),
            "synthetic-user".to_owned(),
            "https://example.invalid".to_owned(),
            String::new(),
            Vec::new(),
        )
        .unwrap_or_else(|error| panic!("test metadata rejected: {error:?}"))
    }

    fn secret(password: &str) -> EntrySecretV1 {
        EntrySecretV1::new(SecretBytes::from_utf8(password.to_owned()), None)
            .unwrap_or_else(|error| panic!("test secret rejected: {error:?}"))
    }

    fn authenticated_fixture() -> &'static [u8] {
        static FIXTURE: OnceLock<Vec<u8>> = OnceLock::new();
        FIXTURE.get_or_init(|| {
            let master = SecretBytes::from_utf8(MASTER_PASSWORD.to_owned());
            let payload = VaultPayloadV1::new(Vec::new())
                .unwrap_or_else(|error| panic!("test payload rejected: {error:?}"));
            let initial = create_structured_vault_v1(
                &master,
                &payload,
                minimum_parameters(),
                &mut SyntheticRandom(0x11),
            )
            .unwrap_or_else(|error| panic!("test vault creation failed: {error:?}"));
            let standard = prepare_create_entry_v1(
                &initial,
                &master,
                EntryId::from_u128(1),
                1_700_000_000_001,
                metadata("standard synthetic entry"),
                secret("standard synthetic password"),
                NewEntryProtectionV1::Standard,
                AuditEventId::from_u128(1),
                &mut SyntheticRandom(0x21),
            )
            .unwrap_or_else(|error| panic!("standard entry creation failed: {error:?}"));
            prepare_create_entry_v1(
                &standard,
                &master,
                EntryId::from_u128(2),
                1_700_000_000_002,
                metadata("protected synthetic entry"),
                secret("protected synthetic password"),
                NewEntryProtectionV1::SecondaryPassword {
                    hint: "public synthetic hint".to_owned(),
                    kdf_parameters: minimum_parameters(),
                    secondary_password: SecretBytes::from_utf8(SECONDARY_PASSWORD.to_owned()),
                },
                AuditEventId::from_u128(2),
                &mut SyntheticRandom(0x31),
            )
            .unwrap_or_else(|error| panic!("protected entry creation failed: {error:?}"))
        })
    }

    #[test]
    fn only_full_authenticated_open_transitions_to_unlocked() {
        let mut application = application(TestIds::working());
        let wrong = SecretBytes::from_utf8("wrong synthetic password".to_owned());
        assert!(matches!(
            application.unlock(authenticated_fixture(), &wrong),
            Err(VaultUnlockError::Authentication(_))
        ));
        assert_eq!(application.status(), SessionStatus::Locked);
        assert_eq!(application.unlocked_summary(), None);

        let master = SecretBytes::from_utf8(MASTER_PASSWORD.to_owned());
        let report = application
            .unlock(authenticated_fixture(), &master)
            .unwrap_or_else(|error| panic!("authenticated unlock failed: {error:?}"));
        assert_eq!(report.summary().revision(), 3);
        assert_eq!(report.summary().entry_count(), 2);
        assert_eq!(application.status(), SessionStatus::Unlocked);
        assert_eq!(application.unlocked_summary(), Some(report.summary()));
        assert_eq!(
            application.clipboard_clear_timeout(),
            Some(core::time::Duration::from_secs(20))
        );
        assert_eq!(
            application.unlock(authenticated_fixture(), &wrong),
            Err(VaultUnlockError::AlreadyUnlocked)
        );
    }

    #[test]
    fn authenticated_entry_view_is_minimal_and_disappears_on_lock() {
        let mut application = application(TestIds::working());
        assert_eq!(
            application.authenticated_entry_summaries(),
            Err(AuthenticatedVaultViewError::VaultLocked)
        );
        assert_eq!(
            application.authenticated_audit_event_summaries(""),
            Err(AuthenticatedVaultViewError::VaultLocked)
        );

        let master = SecretBytes::from_utf8(MASTER_PASSWORD.to_owned());
        application
            .unlock(authenticated_fixture(), &master)
            .unwrap_or_else(|error| panic!("authenticated unlock failed: {error:?}"));
        let summaries = application
            .authenticated_entry_summaries()
            .unwrap_or_else(|error| panic!("authenticated view failed: {error:?}"));
        assert_eq!(summaries.len(), 2);
        assert_eq!(summaries[0].entry_id(), EntryId::from_u128(1));
        assert_eq!(summaries[0].name(), "standard synthetic entry");
        assert_eq!(summaries[0].username(), "synthetic-user");
        assert!(!summaries[0].secondary_password_protected());
        assert!(summaries[1].secondary_password_protected());
        let debug = format!("{:?}", summaries[1]);
        assert!(!debug.contains("protected synthetic entry"));
        assert!(!debug.contains("synthetic-user"));

        let audit = application
            .authenticated_audit_event_summaries("PROTECTED")
            .unwrap_or_else(|error| panic!("authenticated audit view failed: {error:?}"));
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].sequence(), 2);
        assert_eq!(audit[0].timestamp_unix_millis(), 1_700_000_000_002);
        assert_eq!(audit[0].event_type(), AuditEventTypeV1::EntryCreated);
        assert_eq!(
            audit[0].entry_name_snapshot(),
            Some("protected synthetic entry")
        );
        assert!(
            audit[0]
                .changed_fields()
                .contains(AuditChangedFieldsV1::PASSWORD)
        );
        assert!(!format!("{:?}", audit[0]).contains("protected synthetic entry"));
        assert_eq!(
            application.authenticated_audit_event_summaries(&"x".repeat(1_025)),
            Err(AuthenticatedVaultViewError::SearchQueryTooLong)
        );

        let _report = application.lock(LockReason::Explicit);
        assert_eq!(
            application.authenticated_entry_summaries(),
            Err(AuthenticatedVaultViewError::VaultLocked)
        );
        assert_eq!(
            application.authenticated_audit_event_summaries(""),
            Err(AuthenticatedVaultViewError::VaultLocked)
        );
    }

    #[test]
    fn authenticated_settings_change_commits_without_retaining_master_password() {
        let mut application = application(TestIds::working());
        assert_eq!(
            application.authenticated_settings(),
            Err(AuthenticatedVaultViewError::VaultLocked)
        );
        let master = SecretBytes::from_utf8(MASTER_PASSWORD.to_owned());
        application
            .unlock(authenticated_fixture(), &master)
            .unwrap_or_else(|error| panic!("authenticated unlock failed: {error:?}"));
        let current = application
            .authenticated_settings()
            .unwrap_or_else(|error| panic!("authenticated settings failed: {error:?}"));
        let changed = VaultSettingsV1::new(
            ThemeModeV1::Dark,
            [0x79, 0x6c, 0xf2],
            current.auto_lock_seconds(),
            current.clipboard_clear_seconds(),
            false,
            false,
            current.history_policy(),
        )
        .unwrap_or_else(|error| panic!("settings rejected: {error:?}"));
        let prepared = application
            .prepare_settings_change(
                authenticated_fixture(),
                changed,
                1_700_000_000_099,
                AuditEventId::from_u128(99),
                &mut SyntheticRandom(0x91),
            )
            .unwrap_or_else(|error| panic!("settings preparation failed: {error:?}"));
        assert_eq!(application.authenticated_settings(), Ok(current));
        let summary = application
            .commit_persisted_settings_change(prepared)
            .unwrap_or_else(|error| panic!("settings commit failed: {error:?}"));
        assert_eq!(summary.revision(), 4);
        assert_eq!(summary.entry_count(), 2);
        assert_eq!(application.authenticated_settings(), Ok(changed));
    }

    #[test]
    fn secondary_challenge_uses_authenticated_protection_and_redacts_debug() {
        let mut application = application(TestIds::working());
        assert_eq!(
            application.secondary_password_challenge(EntryId::from_u128(2)),
            Err(SecondaryPasswordChallengeError::VaultLocked)
        );

        let master = SecretBytes::from_utf8(MASTER_PASSWORD.to_owned());
        application
            .unlock(authenticated_fixture(), &master)
            .unwrap_or_else(|error| panic!("authenticated unlock failed: {error:?}"));
        assert_eq!(
            application.secondary_password_challenge(EntryId::from_u128(999)),
            Err(SecondaryPasswordChallengeError::EntryNotFound)
        );
        assert_eq!(
            application.secondary_password_challenge(EntryId::from_u128(1)),
            Err(SecondaryPasswordChallengeError::SecondaryPasswordNotRequired)
        );

        let challenge = application
            .secondary_password_challenge(EntryId::from_u128(2))
            .unwrap_or_else(|error| panic!("protected challenge failed: {error:?}"));
        assert_eq!(challenge.entry_id(), EntryId::from_u128(2));
        assert_eq!(challenge.name(), "protected synthetic entry");
        assert_eq!(challenge.hint(), "public synthetic hint");
        let debug = format!("{challenge:?}");
        assert!(!debug.contains("protected synthetic entry"));
        assert!(!debug.contains("public synthetic hint"));
    }

    #[test]
    fn entry_creation_commits_from_authenticated_root_without_retaining_master_password() {
        let mut application = application(TestIds::working());
        let master = SecretBytes::from_utf8(MASTER_PASSWORD.to_owned());
        application
            .unlock(authenticated_fixture(), &master)
            .unwrap_or_else(|error| panic!("authenticated unlock failed: {error:?}"));
        drop(master);

        let stale = application
            .prepare_entry_creation(
                authenticated_fixture(),
                EntryId::from_u128(3),
                1_700_000_000_003,
                metadata("new synthetic entry"),
                secret("new synthetic password"),
                NewEntryProtectionV1::Standard,
                AuditEventId::from_u128(3),
                &mut SyntheticRandom(0x41),
            )
            .unwrap_or_else(|error| panic!("entry preparation failed: {error:?}"));
        let prepared = application
            .prepare_entry_creation(
                authenticated_fixture(),
                EntryId::from_u128(4),
                1_700_000_000_004,
                metadata("committed synthetic entry"),
                secret("committed synthetic password"),
                NewEntryProtectionV1::Standard,
                AuditEventId::from_u128(4),
                &mut SyntheticRandom(0x51),
            )
            .unwrap_or_else(|error| panic!("entry preparation failed: {error:?}"));
        let debug = format!("{prepared:?}");
        assert!(!debug.contains("committed synthetic entry"));
        assert!(!debug.contains("committed synthetic password"));

        let summary = application
            .commit_persisted_entry_creation(prepared)
            .unwrap_or_else(|error| panic!("entry commit failed: {error:?}"));
        assert_eq!(summary.revision(), 4);
        assert_eq!(summary.entry_count(), 3);
        let summaries = application
            .authenticated_entry_summaries()
            .unwrap_or_else(|error| panic!("authenticated view failed: {error:?}"));
        assert_eq!(summaries.len(), 3);
        assert!(
            summaries
                .iter()
                .any(|entry| entry.name() == "committed synthetic entry")
        );
        assert_eq!(
            application.commit_persisted_entry_creation(stale),
            Err(EntryCreationCommitError::StaleCandidate)
        );
    }

    #[test]
    fn entry_modification_commits_from_authenticated_root_and_revokes_old_leases() {
        let mut application = application(TestIds::working());
        let master = SecretBytes::from_utf8(MASTER_PASSWORD.to_owned());
        application
            .unlock(authenticated_fixture(), &master)
            .unwrap_or_else(|error| panic!("authenticated unlock failed: {error:?}"));
        let _old_grant = application
            .issue_entry_lease(
                EntryId::from_u128(1),
                AllowedActions::REVEAL,
                AuthorizationSource::MainWindow,
                core::time::Duration::from_secs(30),
                LeaseUse::Reusable,
            )
            .unwrap_or_else(|error| panic!("old lease failed: {error:?}"));

        let prepared = application
            .prepare_entry_modification(
                authenticated_fixture(),
                EntryId::from_u128(1),
                1_700_000_000_004,
                "renamed synthetic entry".to_owned(),
                "renamed-user".to_owned(),
                None,
                None,
                Some(secret("replacement synthetic password")),
                None,
                AuditEventId::from_u128(3),
                Some((HistoryId::from_u128(1), AuditEventId::from_u128(4))),
                &mut SyntheticRandom(0x41),
            )
            .unwrap_or_else(|error| panic!("modification preparation failed: {error:?}"));
        let summary = application
            .commit_persisted_entry_modification(prepared)
            .unwrap_or_else(|error| panic!("modification commit failed: {error:?}"));
        assert_eq!(summary.revision(), 4);
        assert_eq!(summary.entry_count(), 2);
        let modified = find_entry(
            application
                .opened
                .as_ref()
                .unwrap_or_else(|| panic!("opened context disappeared")),
            EntryId::from_u128(1),
        )
        .unwrap_or_else(|| panic!("modified entry disappeared"));
        assert_eq!(modified.name(), "renamed synthetic entry");
        assert_eq!(modified.username(), "renamed-user");
        assert_eq!(modified.url_text(), "https://example.invalid");
        assert_eq!(application.active_lease_count(), 0);
    }

    #[test]
    fn password_history_can_be_revealed_restored_and_pruned_after_reauthentication() {
        let mut application = application(TestIds::working());
        let master = SecretBytes::from_utf8(MASTER_PASSWORD.to_owned());
        application
            .unlock(authenticated_fixture(), &master)
            .unwrap_or_else(|error| panic!("authenticated unlock failed: {error:?}"));

        let current = application
            .authenticated_settings()
            .unwrap_or_else(|error| panic!("settings read failed: {error:?}"));
        let enabled = VaultSettingsV1::new(
            current.theme(),
            current.accent_rgb(),
            current.auto_lock_seconds(),
            current.clipboard_clear_seconds(),
            current.floating_ball_enabled(),
            current.motion_effects_enabled(),
            PasswordHistoryPolicyV1::enabled(10, 365)
                .unwrap_or_else(|error| panic!("history policy rejected: {error:?}")),
        )
        .unwrap_or_else(|error| panic!("settings rejected: {error:?}"));
        let settings = application
            .prepare_settings_change(
                authenticated_fixture(),
                enabled,
                1_700_000_000_003,
                AuditEventId::from_u128(3),
                &mut SyntheticRandom(0x41),
            )
            .unwrap_or_else(|error| panic!("settings preparation failed: {error:?}"));
        let settings_container = settings.candidate_container().to_vec();
        application
            .commit_persisted_settings_change(settings)
            .unwrap_or_else(|error| panic!("settings commit failed: {error:?}"));

        let modified = application
            .prepare_entry_modification(
                &settings_container,
                EntryId::from_u128(1),
                1_700_000_000_004,
                "standard synthetic entry".to_owned(),
                "synthetic-user".to_owned(),
                None,
                None,
                Some(secret("replacement synthetic password")),
                None,
                AuditEventId::from_u128(4),
                Some((HistoryId::from_u128(10), AuditEventId::from_u128(5))),
                &mut SyntheticRandom(0x51),
            )
            .unwrap_or_else(|error| panic!("modification preparation failed: {error:?}"));
        let modified_container = modified.candidate_container().to_vec();
        application
            .commit_persisted_entry_modification(modified)
            .unwrap_or_else(|error| panic!("modification commit failed: {error:?}"));
        let histories = application
            .authenticated_history_summaries(EntryId::from_u128(1))
            .unwrap_or_else(|error| panic!("history view failed: {error:?}"));
        assert_eq!(histories.len(), 1);
        assert_eq!(histories[0].history_id(), HistoryId::from_u128(10));
        assert_eq!(histories[0].reason(), HistoryReasonV1::ManualChange);

        let grant = application
            .issue_entry_lease(
                EntryId::from_u128(1),
                AllowedActions::REVEAL,
                AuthorizationSource::MainWindow,
                core::time::Duration::from_secs(10),
                LeaseUse::SingleUse,
            )
            .unwrap_or_else(|error| panic!("history lease failed: {error:?}"));
        let historical = application
            .open_history_secret_with_lease(
                grant.lease_id(),
                EntryId::from_u128(1),
                HistoryId::from_u128(10),
            )
            .unwrap_or_else(|error| panic!("history reveal failed: {error:?}"));
        assert_eq!(
            historical.password().expose_secret(),
            b"standard synthetic password"
        );

        let restored = application
            .prepare_history_restore(
                &modified_container,
                EntryId::from_u128(1),
                HistoryId::from_u128(10),
                None,
                1_700_000_000_005,
                AuditEventId::from_u128(6),
                Some((HistoryId::from_u128(11), AuditEventId::from_u128(7))),
                &mut SyntheticRandom(0x61),
            )
            .unwrap_or_else(|error| panic!("history restore preparation failed: {error:?}"));
        let restored_container = restored.candidate_container().to_vec();
        application
            .commit_persisted_entry_modification(restored)
            .unwrap_or_else(|error| panic!("history restore commit failed: {error:?}"));
        let histories = application
            .authenticated_history_summaries(EntryId::from_u128(1))
            .unwrap_or_else(|error| panic!("restored history view failed: {error:?}"));
        assert_eq!(histories.len(), 1);
        assert_eq!(histories[0].reason(), HistoryReasonV1::HistoryRestore);
        let grant = application
            .issue_entry_lease(
                EntryId::from_u128(1),
                AllowedActions::REVEAL,
                AuthorizationSource::MainWindow,
                core::time::Duration::from_secs(10),
                LeaseUse::SingleUse,
            )
            .unwrap_or_else(|error| panic!("restored password lease failed: {error:?}"));
        let current_secret = application
            .open_entry_secret_with_lease(
                grant.lease_id(),
                EntryId::from_u128(1),
                AuthorizationAction::Reveal,
            )
            .unwrap_or_else(|error| panic!("restored password reveal failed: {error:?}"));
        assert_eq!(
            current_secret.password().expose_secret(),
            b"standard synthetic password"
        );
        drop(current_secret);

        let pruned = application
            .prepare_history_prune(
                &restored_container,
                EntryId::from_u128(1),
                HistoryPruneSelectionV1::All,
                None,
                1_700_000_000_006,
                AuditEventId::from_u128(8),
                &mut SyntheticRandom(0x71),
            )
            .unwrap_or_else(|error| panic!("history prune preparation failed: {error:?}"));
        application
            .commit_persisted_entry_modification(pruned)
            .unwrap_or_else(|error| panic!("history prune commit failed: {error:?}"));
        assert!(
            application
                .authenticated_history_summaries(EntryId::from_u128(1))
                .unwrap_or_else(|error| panic!("pruned history view failed: {error:?}"))
                .is_empty()
        );
    }

    #[test]
    fn entry_deletion_commits_from_authenticated_root_and_revokes_old_leases() {
        let mut application = application(TestIds::working());
        let master = SecretBytes::from_utf8(MASTER_PASSWORD.to_owned());
        application
            .unlock(authenticated_fixture(), &master)
            .unwrap_or_else(|error| panic!("authenticated unlock failed: {error:?}"));
        let _old_grant = application
            .issue_entry_lease(
                EntryId::from_u128(1),
                AllowedActions::REVEAL,
                AuthorizationSource::MainWindow,
                core::time::Duration::from_secs(30),
                LeaseUse::Reusable,
            )
            .unwrap_or_else(|error| panic!("old lease failed: {error:?}"));

        assert!(matches!(
            application.prepare_entry_deletion(
                authenticated_fixture(),
                EntryId::from_u128(1),
                "wrong synthetic name",
                1_700_000_000_004,
                None,
                AuditEventId::from_u128(3),
                &mut SyntheticRandom(0x41),
            ),
            Err(EntryDeletionPreparationError::ConfirmationMismatch)
        ));
        let prepared = application
            .prepare_entry_deletion(
                authenticated_fixture(),
                EntryId::from_u128(1),
                "standard synthetic entry",
                1_700_000_000_004,
                None,
                AuditEventId::from_u128(3),
                &mut SyntheticRandom(0x41),
            )
            .unwrap_or_else(|error| panic!("deletion preparation failed: {error:?}"));
        let summary = application
            .commit_persisted_entry_deletion(prepared)
            .unwrap_or_else(|error| panic!("deletion commit failed: {error:?}"));
        assert_eq!(summary.revision(), 4);
        assert_eq!(summary.entry_count(), 1);
        assert!(
            find_entry(
                application
                    .opened
                    .as_ref()
                    .unwrap_or_else(|| panic!("opened context disappeared")),
                EntryId::from_u128(1),
            )
            .is_none()
        );
        assert_eq!(application.active_lease_count(), 0);
    }

    #[test]
    fn entry_lease_uses_authenticated_protection_and_lock_drops_context() {
        let mut application = application(TestIds::working());
        let master = SecretBytes::from_utf8(MASTER_PASSWORD.to_owned());
        application
            .unlock(authenticated_fixture(), &master)
            .unwrap_or_else(|error| panic!("authenticated unlock failed: {error:?}"));

        assert_eq!(
            application.issue_entry_lease(
                EntryId::from_u128(999),
                AllowedActions::REVEAL,
                AuthorizationSource::MainWindow,
                core::time::Duration::from_secs(30),
                LeaseUse::Reusable,
            ),
            Err(EntryLeaseError::EntryNotFound)
        );
        assert_eq!(
            application.issue_entry_lease(
                EntryId::from_u128(2),
                AllowedActions::REVEAL,
                AuthorizationSource::QuickPanel,
                core::time::Duration::from_secs(30),
                LeaseUse::Reusable,
            ),
            Err(EntryLeaseError::Lease(
                LeaseIssueError::SecondaryVerificationRequired
            ))
        );
        let secondary = SecretBytes::from_utf8(SECONDARY_PASSWORD.to_owned());
        assert_eq!(
            application.issue_secondary_authenticated_entry_lease(
                EntryId::from_u128(1),
                &secondary,
                AllowedActions::REVEAL,
                AuthorizationSource::MainWindow,
                core::time::Duration::from_secs(30),
                LeaseUse::Reusable,
            ),
            Err(EntryLeaseError::SecondaryPasswordNotRequired)
        );
        let wrong_secondary = SecretBytes::from_utf8("wrong synthetic secondary".to_owned());
        assert!(matches!(
            application.issue_secondary_authenticated_entry_lease(
                EntryId::from_u128(2),
                &wrong_secondary,
                AllowedActions::REVEAL,
                AuthorizationSource::QuickPanel,
                core::time::Duration::from_secs(30),
                LeaseUse::Reusable,
            ),
            Err(EntryLeaseError::SecondaryAuthentication(_))
        ));
        let protected_grant = application
            .issue_secondary_authenticated_entry_lease(
                EntryId::from_u128(2),
                &secondary,
                AllowedActions::REVEAL,
                AuthorizationSource::QuickPanel,
                core::time::Duration::from_secs(30),
                LeaseUse::Reusable,
            )
            .unwrap_or_else(|error| panic!("protected lease failed: {error:?}"));
        assert_eq!(application.protected_lease_keys.len(), 1);
        assert!(matches!(
            application.open_entry_secret_with_lease(
                protected_grant.lease_id(),
                EntryId::from_u128(2),
                AuthorizationAction::Copy,
            ),
            Err(EntrySecretAccessError::Authorization(
                AuthorizationError::ActionNotAllowed
            ))
        ));
        let revealed = application
            .open_entry_secret_with_lease(
                protected_grant.lease_id(),
                EntryId::from_u128(2),
                AuthorizationAction::Reveal,
            )
            .unwrap_or_else(|error| panic!("protected reveal failed: {error:?}"));
        assert_eq!(
            revealed.password().expose_secret(),
            b"protected synthetic password"
        );
        assert_eq!(format!("{revealed:?}"), "AuthorizedEntrySecret([REDACTED])");
        drop(revealed);
        assert_eq!(
            application.revoke_source(AuthorizationSource::QuickPanel),
            1
        );
        assert!(application.protected_lease_keys.is_empty());
        assert!(matches!(
            application.open_entry_secret_with_lease(
                protected_grant.lease_id(),
                EntryId::from_u128(2),
                AuthorizationAction::Reveal,
            ),
            Err(EntrySecretAccessError::Authorization(
                AuthorizationError::UnknownLease
            ))
        ));

        let copy_once = application
            .issue_secondary_authenticated_entry_lease(
                EntryId::from_u128(2),
                &secondary,
                AllowedActions::COPY,
                AuthorizationSource::MainWindow,
                core::time::Duration::from_secs(30),
                LeaseUse::SingleUse,
            )
            .unwrap_or_else(|error| panic!("single-use protected lease failed: {error:?}"));
        assert_eq!(application.protected_lease_keys.len(), 1);
        let copied = application
            .open_entry_secret_with_lease(
                copy_once.lease_id(),
                EntryId::from_u128(2),
                AuthorizationAction::Copy,
            )
            .unwrap_or_else(|error| panic!("protected copy open failed: {error:?}"));
        assert_eq!(
            copied.password().expose_secret(),
            b"protected synthetic password"
        );
        drop(copied);
        assert!(application.protected_lease_keys.is_empty());
        assert!(matches!(
            application.open_entry_secret_with_lease(
                copy_once.lease_id(),
                EntryId::from_u128(2),
                AuthorizationAction::Copy,
            ),
            Err(EntrySecretAccessError::Authorization(
                AuthorizationError::UnknownLease
            ))
        ));

        let _protected_until_lock = application
            .issue_secondary_authenticated_entry_lease(
                EntryId::from_u128(2),
                &secondary,
                AllowedActions::REVEAL,
                AuthorizationSource::MainWindow,
                core::time::Duration::from_secs(30),
                LeaseUse::Reusable,
            )
            .unwrap_or_else(|error| panic!("live protected lease failed: {error:?}"));
        assert_eq!(application.protected_lease_keys.len(), 1);
        let grant = application
            .issue_entry_lease(
                EntryId::from_u128(1),
                AllowedActions::REVEAL.union(AllowedActions::COPY),
                AuthorizationSource::MainWindow,
                core::time::Duration::from_secs(30),
                LeaseUse::Reusable,
            )
            .unwrap_or_else(|error| panic!("standard lease failed: {error:?}"));
        assert_eq!(application.active_lease_count(), 2);
        assert_eq!(
            application.authorize_action(
                grant.lease_id(),
                EntryId::from_u128(1),
                AuthorizationAction::Edit,
            ),
            Err(AuthorizationError::ActionNotAllowed)
        );
        let standard_revealed = application
            .open_entry_secret_with_lease(
                grant.lease_id(),
                EntryId::from_u128(1),
                AuthorizationAction::Reveal,
            )
            .unwrap_or_else(|error| panic!("standard reveal failed: {error:?}"));
        assert_eq!(
            standard_revealed.password().expose_secret(),
            b"standard synthetic password"
        );
        drop(standard_revealed);

        application.lock_for_security_event(LockReason::WorkstationLocked);
        assert_eq!(application.status(), SessionStatus::Locked);
        assert_eq!(application.unlocked_summary(), None);
        assert_eq!(application.active_lease_count(), 0);
        assert!(application.protected_lease_keys.is_empty());
        assert_eq!(
            application.authorize_action(
                grant.lease_id(),
                EntryId::from_u128(1),
                AuthorizationAction::Reveal,
            ),
            Err(AuthorizationError::VaultLocked)
        );
        assert_eq!(
            application.last_lock_reason(),
            Some(LockReason::WorkstationLocked)
        );
    }

    #[test]
    fn protected_lease_expiry_removes_retained_dek() {
        let clock = AdjustableClock::new(10_000);
        let mut application = VaultApplicationService::new(
            clock.clone(),
            TestIds::working(),
            AuthorizationPolicy::default(),
        );
        let master = SecretBytes::from_utf8(MASTER_PASSWORD.to_owned());
        application
            .unlock(authenticated_fixture(), &master)
            .unwrap_or_else(|error| panic!("authenticated unlock failed: {error:?}"));
        let secondary = SecretBytes::from_utf8(SECONDARY_PASSWORD.to_owned());
        let grant = application
            .issue_secondary_authenticated_entry_lease(
                EntryId::from_u128(2),
                &secondary,
                AllowedActions::REVEAL,
                AuthorizationSource::QuickPanel,
                core::time::Duration::from_secs(1),
                LeaseUse::Reusable,
            )
            .unwrap_or_else(|error| panic!("protected lease failed: {error:?}"));
        assert_eq!(application.protected_lease_keys.len(), 1);

        clock.advance(1_000);
        assert_eq!(application.active_lease_count(), 0);
        assert!(application.protected_lease_keys.is_empty());
        assert!(matches!(
            application.open_entry_secret_with_lease(
                grant.lease_id(),
                EntryId::from_u128(2),
                AuthorizationAction::Reveal,
            ),
            Err(EntrySecretAccessError::Authorization(
                AuthorizationError::UnknownLease
            ))
        ));
    }

    #[test]
    fn session_id_failure_drops_authenticated_open_and_stays_locked() {
        let mut application = application(TestIds::failing_session());
        let master = SecretBytes::from_utf8(MASTER_PASSWORD.to_owned());
        assert_eq!(
            application.unlock(authenticated_fixture(), &master),
            Err(VaultUnlockError::SessionTransition(
                SessionTransitionError::IdGenerationFailed
            ))
        );
        assert_eq!(application.status(), SessionStatus::Locked);
        assert_eq!(application.unlocked_summary(), None);
        let debug = format!("{application:?}");
        assert!(!debug.contains(MASTER_PASSWORD));
        assert!(!debug.contains("protected synthetic entry"));
    }
}
