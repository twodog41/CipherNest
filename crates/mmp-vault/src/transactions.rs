use core::cmp::Reverse;
use core::fmt;

use mmp_crypto::{
    ARGON2_SALT_LENGTH, AeadBlob, CryptoError, KdfParameters, SecretBytes, SecretKey,
    derive_audit_key, derive_secondary_password_key, generate_secret_key, secret_keys_match,
};
use mmp_domain::{AuditEventId, CryptographicRandomSource, EntryId, HistoryId, VaultId};

use crate::codec::replace_vault_payload_with_authenticated_root_v1;
use crate::payload::{
    ENTRY_CREDENTIAL_FILE_TAG_PREFIX, ENTRY_EXPIRY_TAG_PREFIX, EncryptedEntryPartsV1,
};
use crate::{
    AuditChangedFieldsV1, AuditEventTypeV1, AuditEventV1, AuditLogError, EncryptedEntryV1,
    EntryCryptographicError, EntryProtectionDescriptorV1, EntrySecretV1, HistoryReasonV1,
    MAX_NAME_LENGTH, MAX_NOTES_LENGTH, MAX_SECONDARY_HINT_LENGTH, MAX_TAG_COUNT, MAX_TAG_LENGTH,
    MAX_URL_TEXT_LENGTH, MAX_USERNAME_LENGTH, OpenedStructuredVaultV1, PasswordHistoryPolicyV1,
    PayloadFormatError, SecondaryPasswordDescriptorV1, StructuredVaultError, VaultFormatError,
    VaultPayloadV1, VaultSettingsV1, create_next_audit_event_v1, encode_payload_v1,
    open_current_entry_secret_v1, open_protected_entry_dek_v1, open_standard_entry_dek_v1,
    open_structured_vault_v1, replace_vault_payload_v1, seal_current_entry_secret_v1,
    seal_history_entry_secret_v1, verify_audit_chain_v1, wrap_protected_entry_dek_v1,
    wrap_standard_entry_dek_v1,
};

const MILLIS_PER_DAY: u64 = 24 * 60 * 60 * 1_000;

/// Validation or cryptographic failure while building an unpersisted vault mutation candidate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VaultMutationErrorV1 {
    /// The current container, canonical payload, or existing audit chain was not valid.
    Open(StructuredVaultError),
    /// The selected recovery container or its audit chain was not valid.
    RecoveryOpen(StructuredVaultError),
    /// A newly assembled payload violated a canonical format invariant.
    Payload(PayloadFormatError),
    /// A new or reconstructed audit chain was invalid.
    Audit(AuditLogError),
    /// A key could not be generated or derived.
    Cryptographic(CryptoError),
    /// Entry-level wrapping, encryption, or authentication failed.
    EntryCryptographic(EntryCryptographicError),
    /// Re-encrypting the outer payload at the next revision failed.
    Container(VaultFormatError),
    /// The requested entry identifier already exists.
    DuplicateEntryId,
    /// The reserved all-zero entry identifier was supplied.
    InvalidEntryId,
    /// No entry has the requested identifier.
    EntryNotFound,
    /// The recovery belongs to a different vault identity.
    RecoveryVaultIdentityMismatch,
    /// The recovery uses a different root key and its entry ciphertexts cannot be transplanted.
    RecoveryRootKeyMismatch,
    /// The mutation timestamp is zero or older than the entry's previous update time.
    InvalidTimestamp,
    /// A protected entry requires a secondary password for modification.
    SecondaryPasswordRequired,
    /// A standard entry must not be given a secondary-password credential.
    UnexpectedSecondaryPassword,
    /// A secondary password cannot be empty.
    EmptySecondaryPassword,
    /// The requested protection operation does not apply to the entry's authenticated mode.
    ProtectionModeMismatch,
    /// An enabled history policy requires a unique snapshot ID for a password replacement.
    HistoryIdRequired,
    /// A history ID was supplied even though no snapshot will be created.
    UnexpectedHistoryId,
    /// The requested history ID is already present on the entry.
    DuplicateHistoryId,
    /// No history snapshot has the requested identifier.
    HistoryNotFound,
    /// Pruning occurred but the caller did not supply its separate audit-event ID.
    HistoryPruneAuditIdRequired,
    /// A prune audit-event ID was supplied although no snapshots were pruned.
    UnexpectedHistoryPruneAuditId,
    /// The requested edit would not change any field.
    NoChanges,
}

/// Plaintext entry metadata available only inside an authenticated vault session.
pub struct EntryMetadataV1 {
    name: String,
    username: String,
    url_text: String,
    notes: String,
    tags: Vec<String>,
}

impl EntryMetadataV1 {
    /// Creates bounded metadata and canonicalizes the tag set.
    pub fn new(
        name: String,
        username: String,
        url_text: String,
        notes: String,
        mut tags: Vec<String>,
    ) -> Result<Self, PayloadFormatError> {
        validate_text(&name, MAX_NAME_LENGTH, true)?;
        validate_text(&username, MAX_USERNAME_LENGTH, false)?;
        validate_text(&url_text, MAX_URL_TEXT_LENGTH, false)?;
        validate_text(&notes, MAX_NOTES_LENGTH, false)?;
        if tags.len() > MAX_TAG_COUNT {
            return Err(PayloadFormatError::TooManyTags);
        }
        for tag in &tags {
            validate_text(tag, MAX_TAG_LENGTH, true)?;
        }
        tags.sort_unstable_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
        tags.dedup_by(|left, right| left.as_bytes() == right.as_bytes());
        Ok(Self {
            name,
            username,
            url_text,
            notes,
            tags,
        })
    }

    /// Sets or clears the optional reminder deadline without changing the v1 file layout.
    pub fn set_expires_at_unix_millis(
        &mut self,
        expires_at_unix_millis: Option<u64>,
    ) -> Result<(), PayloadFormatError> {
        self.tags
            .retain(|tag| !tag.starts_with(ENTRY_EXPIRY_TAG_PREFIX));
        if let Some(value) = expires_at_unix_millis {
            if value == 0 {
                return Err(PayloadFormatError::InvalidTimestamp);
            }
            if self.tags.len() >= MAX_TAG_COUNT {
                return Err(PayloadFormatError::TooManyTags);
            }
            self.tags.push(format!("{ENTRY_EXPIRY_TAG_PREFIX}{value}"));
            self.tags
                .sort_unstable_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
        }
        Ok(())
    }

    /// Marks the encrypted password payload as an imported UTF-8 credential file.
    pub fn set_credential_file_name(
        &mut self,
        file_name: Option<String>,
    ) -> Result<(), PayloadFormatError> {
        if let Some(file_name) = file_name.as_deref() {
            let maximum_length = MAX_TAG_LENGTH - ENTRY_CREDENTIAL_FILE_TAG_PREFIX.len();
            validate_text(file_name, maximum_length, true)?;
            if file_name.chars().any(char::is_control)
                || file_name.contains('/')
                || file_name.contains('\\')
            {
                return Err(PayloadFormatError::InvalidCredentialFileName);
            }
        }
        self.tags
            .retain(|tag| !tag.starts_with(ENTRY_CREDENTIAL_FILE_TAG_PREFIX));
        if let Some(file_name) = file_name {
            if self.tags.len() >= MAX_TAG_COUNT {
                return Err(PayloadFormatError::TooManyTags);
            }
            self.tags
                .push(format!("{ENTRY_CREDENTIAL_FILE_TAG_PREFIX}{file_name}"));
            self.tags
                .sort_unstable_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
        }
        Ok(())
    }
}

impl fmt::Debug for EntryMetadataV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("EntryMetadataV1([REDACTED])")
    }
}

/// Protection requested for a newly created entry.
pub enum NewEntryProtectionV1 {
    /// The unlocked vault root is sufficient to unwrap the entry DEK.
    Standard,
    /// The entry DEK additionally depends on this secondary password.
    SecondaryPassword {
        /// User-authored hint encrypted in the outer payload.
        hint: String,
        /// Resource-bounded per-entry Argon2id parameters.
        kdf_parameters: KdfParameters,
        /// Owned credential that is zeroized after the transaction.
        secondary_password: SecretBytes,
    },
}

impl fmt::Debug for NewEntryProtectionV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Standard => formatter.write_str("Standard"),
            Self::SecondaryPassword { .. } => formatter.write_str("SecondaryPassword([REDACTED])"),
        }
    }
}

/// Credential required to modify an existing entry without changing its protection mode.
pub enum EntryModificationCredentialV1 {
    /// Selects a standard entry.
    Standard,
    /// Supplies the protected entry's secondary password.
    SecondaryPassword(SecretBytes),
}

/// Explicit transition for an entry's DEK-wrapping protection.
///
/// Every password is owned by a zeroizing container. Existing credentials are required for any
/// transition out of a protected mode; UI code cannot request an unauthenticated downgrade.
pub enum EntryProtectionChangeV1 {
    /// Change a standard entry so its DEK also depends on a new secondary password.
    EnableSecondaryPassword {
        /// New encrypted hint. It must not contain the answer itself.
        hint: String,
        /// Resource-bounded parameters for the new per-entry derivation.
        kdf_parameters: KdfParameters,
        /// New non-empty secondary password.
        secondary_password: SecretBytes,
    },
    /// Rotate a protected entry's credential, parameters, salt, wrapping nonce, or hint.
    ReconfigureSecondaryPassword {
        /// Credential that authenticates and opens the current protected DEK wrapping.
        current_secondary_password: SecretBytes,
        /// Replacement encrypted hint.
        hint: String,
        /// Resource-bounded parameters used with a newly generated salt.
        kdf_parameters: KdfParameters,
        /// Replacement credential, or `None` to retain the current password while rewrapping.
        new_secondary_password: Option<SecretBytes>,
    },
    /// Remove the second wrapping factor after authenticating the current secondary password.
    DisableSecondaryPassword {
        /// Credential that authenticates and opens the current protected DEK wrapping.
        current_secondary_password: SecretBytes,
    },
}

impl fmt::Debug for EntryProtectionChangeV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EnableSecondaryPassword { .. } => {
                formatter.write_str("EnableSecondaryPassword([REDACTED])")
            }
            Self::ReconfigureSecondaryPassword { .. } => {
                formatter.write_str("ReconfigureSecondaryPassword([REDACTED])")
            }
            Self::DisableSecondaryPassword { .. } => {
                formatter.write_str("DisableSecondaryPassword([REDACTED])")
            }
        }
    }
}

impl fmt::Debug for EntryModificationCredentialV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Standard => formatter.write_str("Standard"),
            Self::SecondaryPassword(_) => formatter.write_str("SecondaryPassword([REDACTED])"),
        }
    }
}

/// Optional password replacement details for an entry modification.
pub struct PasswordReplacementV1 {
    secret: EntrySecretV1,
    history_id: Option<HistoryId>,
    reason: HistoryReasonV1,
    prune_audit_event_id: Option<AuditEventId>,
}

/// Explicit history deletion scope for one authenticated entry.
pub enum HistoryPruneSelectionV1 {
    /// Delete exactly one encrypted snapshot.
    One(HistoryId),
    /// Delete every encrypted snapshot owned by the entry.
    All,
}

impl fmt::Debug for HistoryPruneSelectionV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::One(_) => formatter.write_str("One([REDACTED])"),
            Self::All => formatter.write_str("All"),
        }
    }
}

impl PasswordReplacementV1 {
    /// Creates replacement details. History IDs are checked against the authenticated policy
    /// while the candidate is built.
    #[must_use]
    pub fn new(
        secret: EntrySecretV1,
        history_id: Option<HistoryId>,
        reason: HistoryReasonV1,
        prune_audit_event_id: Option<AuditEventId>,
    ) -> Self {
        Self {
            secret,
            history_id,
            reason,
            prune_audit_event_id,
        }
    }
}

impl fmt::Debug for PasswordReplacementV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PasswordReplacementV1")
            .field("secret", &"[REDACTED]")
            .field("history_id", &self.history_id.map(|_| "[REDACTED]"))
            .field("reason", &self.reason)
            .field(
                "prune_audit_event_id",
                &self.prune_audit_event_id.map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Builds a one-revision-newer candidate containing a newly encrypted entry and audit event.
///
/// The returned bytes are not persisted. The caller must commit them through the desktop
/// expected-revision/recovery transaction.
#[allow(clippy::too_many_arguments)]
pub fn prepare_create_entry_v1<R>(
    container: &[u8],
    master_password: &SecretBytes,
    entry_id: EntryId,
    timestamp_unix_millis: u64,
    metadata: EntryMetadataV1,
    secret: EntrySecretV1,
    protection: NewEntryProtectionV1,
    audit_event_id: AuditEventId,
    random: &mut R,
) -> Result<Vec<u8>, VaultMutationErrorV1>
where
    R: CryptographicRandomSource,
{
    let opened =
        open_structured_vault_v1(container, master_password).map_err(VaultMutationErrorV1::Open)?;
    prepare_create_entry_from_authenticated_open_v1(
        container,
        &opened,
        entry_id,
        timestamp_unix_millis,
        metadata,
        secret,
        protection,
        audit_event_id,
        random,
    )
}

/// Builds a one-revision-newer entry candidate from the root context retained by an authenticated
/// application session, without retaining or requesting the master password again.
#[allow(clippy::too_many_arguments)]
pub fn prepare_create_entry_from_authenticated_open_v1<R>(
    container: &[u8],
    authenticated: &OpenedStructuredVaultV1,
    entry_id: EntryId,
    timestamp_unix_millis: u64,
    metadata: EntryMetadataV1,
    secret: EntrySecretV1,
    protection: NewEntryProtectionV1,
    audit_event_id: AuditEventId,
    random: &mut R,
) -> Result<Vec<u8>, VaultMutationErrorV1>
where
    R: CryptographicRandomSource,
{
    if entry_id.is_zero() {
        return Err(VaultMutationErrorV1::InvalidEntryId);
    }
    if timestamp_unix_millis == 0 {
        return Err(VaultMutationErrorV1::InvalidTimestamp);
    }
    let encoded_payload =
        encode_payload_v1(authenticated.payload()).map_err(VaultMutationErrorV1::Payload)?;
    let payload =
        crate::decode_payload_v1(&encoded_payload).map_err(VaultMutationErrorV1::Payload)?;
    let (settings, mut entries, mut audit_events) = payload.into_parts();
    if entries.iter().any(|entry| entry.entry_id() == entry_id) {
        return Err(VaultMutationErrorV1::DuplicateEntryId);
    }

    let opened_vault = authenticated.opened_vault();
    let vault_id = opened_vault.vault_id();
    let root_key = opened_vault.root_key();
    let entry_dek = generate_secret_key(random).map_err(VaultMutationErrorV1::Cryptographic)?;
    let protected = matches!(protection, NewEntryProtectionV1::SecondaryPassword { .. });
    let (protection, wrapped_dek) = match protection {
        NewEntryProtectionV1::Standard => (
            EntryProtectionDescriptorV1::Standard,
            wrap_standard_entry_dek_v1(root_key, vault_id, entry_id, &entry_dek, random)
                .map_err(VaultMutationErrorV1::EntryCryptographic)?,
        ),
        NewEntryProtectionV1::SecondaryPassword {
            hint,
            kdf_parameters,
            secondary_password,
        } => {
            if secondary_password.expose_secret().is_empty() {
                return Err(VaultMutationErrorV1::EmptySecondaryPassword);
            }
            if hint.len() > MAX_SECONDARY_HINT_LENGTH {
                return Err(VaultMutationErrorV1::Payload(
                    PayloadFormatError::TextTooLong,
                ));
            }
            let mut salt = [0_u8; ARGON2_SALT_LENGTH];
            random.fill_bytes(&mut salt).map_err(|_| {
                VaultMutationErrorV1::Cryptographic(CryptoError::RandomSourceFailed)
            })?;
            if salt.iter().all(|byte| *byte == 0) {
                return Err(VaultMutationErrorV1::Cryptographic(
                    CryptoError::RandomSourceFailed,
                ));
            }
            let secondary_key =
                derive_secondary_password_key(&secondary_password, &salt, kdf_parameters)
                    .map_err(VaultMutationErrorV1::Cryptographic)?;
            let wrapped = wrap_protected_entry_dek_v1(
                root_key,
                &secondary_key,
                vault_id,
                entry_id,
                &entry_dek,
                random,
            )
            .map_err(VaultMutationErrorV1::EntryCryptographic)?;
            let descriptor = SecondaryPasswordDescriptorV1::new(hint, kdf_parameters, salt)
                .map_err(VaultMutationErrorV1::Payload)?;
            (
                EntryProtectionDescriptorV1::SecondaryPassword(descriptor),
                wrapped,
            )
        }
    };
    let secret_blob = seal_current_entry_secret_v1(&entry_dek, vault_id, entry_id, &secret, random)
        .map_err(VaultMutationErrorV1::EntryCryptographic)?;
    let audit_name = metadata.name.clone();
    entries.push(
        EncryptedEntryV1::new(
            entry_id,
            timestamp_unix_millis,
            timestamp_unix_millis,
            metadata.name,
            metadata.username,
            metadata.url_text,
            metadata.notes,
            metadata.tags,
            protection,
            wrapped_dek,
            secret_blob,
            Vec::new(),
        )
        .map_err(VaultMutationErrorV1::Payload)?,
    );
    let mut changed_fields = AuditChangedFieldsV1::NAME
        .union(AuditChangedFieldsV1::USERNAME)
        .union(AuditChangedFieldsV1::URL_TEXT)
        .union(AuditChangedFieldsV1::NOTES)
        .union(AuditChangedFieldsV1::TAGS)
        .union(AuditChangedFieldsV1::PASSWORD)
        .union(AuditChangedFieldsV1::PROTECTION);
    if protected {
        changed_fields = changed_fields.union(AuditChangedFieldsV1::SECONDARY_HINT);
    }
    append_entry_audit(
        root_key,
        vault_id,
        &mut audit_events,
        audit_event_id,
        timestamp_unix_millis,
        AuditEventTypeV1::EntryCreated,
        entry_id,
        audit_name,
        changed_fields,
    )?;
    finish_candidate_from_authenticated_open(
        container,
        authenticated,
        settings,
        entries,
        audit_events,
        random,
    )
}

/// Builds a one-revision-newer entry-modification candidate.
///
/// Protection mode is intentionally immutable in this transaction; callers use
/// [`prepare_change_entry_protection_v1`] for an explicit DEK rewrap. Protected entries must supply
/// their secondary password even for metadata-only edits. When a password changes, the
/// authenticated history policy determines whether the old confirmed password is snapshotted.
#[allow(clippy::too_many_arguments)]
pub fn prepare_modify_entry_v1<R>(
    container: &[u8],
    master_password: &SecretBytes,
    entry_id: EntryId,
    timestamp_unix_millis: u64,
    metadata: EntryMetadataV1,
    replacement: Option<PasswordReplacementV1>,
    credential: EntryModificationCredentialV1,
    audit_event_id: AuditEventId,
    random: &mut R,
) -> Result<Vec<u8>, VaultMutationErrorV1>
where
    R: CryptographicRandomSource,
{
    let opened =
        open_structured_vault_v1(container, master_password).map_err(VaultMutationErrorV1::Open)?;
    prepare_modify_entry_from_authenticated_open_v1(
        container,
        &opened,
        entry_id,
        timestamp_unix_millis,
        metadata,
        replacement,
        credential,
        audit_event_id,
        random,
    )
}

/// Builds an entry-modification candidate from the authenticated root context retained by the
/// unlocked application session, without requesting or retaining the master password again.
#[allow(clippy::too_many_arguments)]
pub fn prepare_modify_entry_from_authenticated_open_v1<R>(
    container: &[u8],
    authenticated: &OpenedStructuredVaultV1,
    entry_id: EntryId,
    timestamp_unix_millis: u64,
    metadata: EntryMetadataV1,
    replacement: Option<PasswordReplacementV1>,
    credential: EntryModificationCredentialV1,
    audit_event_id: AuditEventId,
    random: &mut R,
) -> Result<Vec<u8>, VaultMutationErrorV1>
where
    R: CryptographicRandomSource,
{
    if entry_id.is_zero() {
        return Err(VaultMutationErrorV1::InvalidEntryId);
    }
    if timestamp_unix_millis == 0 {
        return Err(VaultMutationErrorV1::InvalidTimestamp);
    }
    let encoded_payload =
        encode_payload_v1(authenticated.payload()).map_err(VaultMutationErrorV1::Payload)?;
    let payload =
        crate::decode_payload_v1(&encoded_payload).map_err(VaultMutationErrorV1::Payload)?;
    let (settings, mut entries, mut audit_events) = payload.into_parts();
    let position = entries
        .iter()
        .position(|entry| entry.entry_id() == entry_id)
        .ok_or(VaultMutationErrorV1::EntryNotFound)?;
    let parts = entries.remove(position).into_parts();
    if timestamp_unix_millis < parts.updated_at_unix_millis {
        return Err(VaultMutationErrorV1::InvalidTimestamp);
    }

    let opened_vault = authenticated.opened_vault();
    let vault_id = opened_vault.vault_id();
    let root_key = opened_vault.root_key();
    let entry_dek = open_entry_dek(root_key, vault_id, &parts, credential)?;
    let mut changed_fields = metadata_changed_fields(&parts, &metadata);
    let mut histories = parts.history_snapshots;
    let mut secret_blob = parts.secret_blob;
    let mut prune_audit_event_id = None;
    let mut pruned_count = 0_usize;

    if let Some(replacement) = replacement {
        changed_fields = changed_fields.union(AuditChangedFieldsV1::PASSWORD);
        let old_secret = open_current_entry_secret_v1(&entry_dek, vault_id, entry_id, &secret_blob)
            .map_err(VaultMutationErrorV1::EntryCryptographic)?;
        match settings.history_policy() {
            PasswordHistoryPolicyV1::Disabled => {
                if replacement.history_id.is_some() {
                    return Err(VaultMutationErrorV1::UnexpectedHistoryId);
                }
                if replacement.prune_audit_event_id.is_some() {
                    return Err(VaultMutationErrorV1::UnexpectedHistoryPruneAuditId);
                }
            }
            policy @ PasswordHistoryPolicyV1::Enabled { .. } => {
                let history_id = replacement
                    .history_id
                    .ok_or(VaultMutationErrorV1::HistoryIdRequired)?;
                if histories
                    .iter()
                    .any(|snapshot| snapshot.history_id() == history_id)
                {
                    return Err(VaultMutationErrorV1::DuplicateHistoryId);
                }
                histories.push(
                    seal_history_entry_secret_v1(
                        &entry_dek,
                        vault_id,
                        entry_id,
                        history_id,
                        timestamp_unix_millis,
                        replacement.reason,
                        &old_secret.into_confirmed(),
                        random,
                    )
                    .map_err(VaultMutationErrorV1::EntryCryptographic)?,
                );
                changed_fields = changed_fields.union(AuditChangedFieldsV1::HISTORY);
                pruned_count = apply_history_policy(&mut histories, policy, timestamp_unix_millis);
                prune_audit_event_id = replacement.prune_audit_event_id;
                if pruned_count == 0 && prune_audit_event_id.is_some() {
                    return Err(VaultMutationErrorV1::UnexpectedHistoryPruneAuditId);
                }
                if pruned_count > 0 && prune_audit_event_id.is_none() {
                    return Err(VaultMutationErrorV1::HistoryPruneAuditIdRequired);
                }
            }
        }
        secret_blob = seal_current_entry_secret_v1(
            &entry_dek,
            vault_id,
            entry_id,
            &replacement.secret,
            random,
        )
        .map_err(VaultMutationErrorV1::EntryCryptographic)?;
    }

    if changed_fields.is_empty() {
        return Err(VaultMutationErrorV1::NoChanges);
    }
    let audit_name = metadata.name.clone();
    entries.push(
        EncryptedEntryV1::new(
            entry_id,
            parts.created_at_unix_millis,
            timestamp_unix_millis,
            metadata.name,
            metadata.username,
            metadata.url_text,
            metadata.notes,
            metadata.tags,
            parts.protection,
            parts.wrapped_dek,
            secret_blob,
            histories,
        )
        .map_err(VaultMutationErrorV1::Payload)?,
    );
    append_entry_audit(
        root_key,
        vault_id,
        &mut audit_events,
        audit_event_id,
        timestamp_unix_millis,
        AuditEventTypeV1::EntryModified,
        entry_id,
        audit_name.clone(),
        changed_fields,
    )?;
    if pruned_count > 0 {
        append_entry_audit(
            root_key,
            vault_id,
            &mut audit_events,
            prune_audit_event_id.ok_or(VaultMutationErrorV1::HistoryPruneAuditIdRequired)?,
            timestamp_unix_millis,
            AuditEventTypeV1::HistoryPruned,
            entry_id,
            audit_name,
            AuditChangedFieldsV1::HISTORY,
        )?;
    }
    finish_candidate_from_authenticated_open(
        container,
        authenticated,
        settings,
        entries,
        audit_events,
        random,
    )
}

/// Builds a candidate that changes only an entry DEK's wrapping protection.
///
/// The entry DEK is authenticated and rewrapped but never replaced. Consequently the current
/// secret and every history ciphertext remain byte-for-byte unchanged. Disabling or reconfiguring
/// secondary protection requires successful authenticated opening with the current credential.
#[allow(clippy::too_many_arguments)]
pub fn prepare_change_entry_protection_v1<R>(
    container: &[u8],
    master_password: &SecretBytes,
    entry_id: EntryId,
    change: EntryProtectionChangeV1,
    timestamp_unix_millis: u64,
    audit_event_id: AuditEventId,
    random: &mut R,
) -> Result<Vec<u8>, VaultMutationErrorV1>
where
    R: CryptographicRandomSource,
{
    if entry_id.is_zero() {
        return Err(VaultMutationErrorV1::InvalidEntryId);
    }
    if timestamp_unix_millis == 0 {
        return Err(VaultMutationErrorV1::InvalidTimestamp);
    }
    let opened =
        open_structured_vault_v1(container, master_password).map_err(VaultMutationErrorV1::Open)?;
    let (opened_vault, payload) = opened.into_parts();
    let (settings, mut entries, mut audit_events) = payload.into_parts();
    let position = entries
        .iter()
        .position(|entry| entry.entry_id() == entry_id)
        .ok_or(VaultMutationErrorV1::EntryNotFound)?;
    let parts = entries.remove(position).into_parts();
    if timestamp_unix_millis < parts.updated_at_unix_millis {
        return Err(VaultMutationErrorV1::InvalidTimestamp);
    }

    let vault_id = opened_vault.vault_id();
    let root_key = opened_vault.root_key();
    let (protection, wrapped_dek, hint_changed) = match change {
        EntryProtectionChangeV1::EnableSecondaryPassword {
            hint,
            kdf_parameters,
            secondary_password,
        } => {
            if !matches!(parts.protection, EntryProtectionDescriptorV1::Standard) {
                return Err(VaultMutationErrorV1::ProtectionModeMismatch);
            }
            let entry_dek =
                open_standard_entry_dek_v1(root_key, vault_id, entry_id, &parts.wrapped_dek)
                    .map_err(VaultMutationErrorV1::EntryCryptographic)?;
            let (descriptor, wrapped_dek) = wrap_entry_dek_with_secondary(
                root_key,
                vault_id,
                entry_id,
                &entry_dek,
                hint,
                kdf_parameters,
                &secondary_password,
                random,
            )?;
            (descriptor, wrapped_dek, true)
        }
        EntryProtectionChangeV1::ReconfigureSecondaryPassword {
            current_secondary_password,
            hint,
            kdf_parameters,
            new_secondary_password,
        } => {
            let EntryProtectionDescriptorV1::SecondaryPassword(current_descriptor) =
                &parts.protection
            else {
                return Err(VaultMutationErrorV1::ProtectionModeMismatch);
            };
            let hint_changed = current_descriptor.hint() != hint;
            let current_secondary_key = derive_secondary_password_key(
                &current_secondary_password,
                current_descriptor.kdf_salt(),
                current_descriptor.kdf_parameters(),
            )
            .map_err(VaultMutationErrorV1::Cryptographic)?;
            let entry_dek = open_protected_entry_dek_v1(
                root_key,
                &current_secondary_key,
                vault_id,
                entry_id,
                &parts.wrapped_dek,
            )
            .map_err(VaultMutationErrorV1::EntryCryptographic)?;
            let replacement_password = new_secondary_password
                .as_ref()
                .unwrap_or(&current_secondary_password);
            let (descriptor, wrapped_dek) = wrap_entry_dek_with_secondary(
                root_key,
                vault_id,
                entry_id,
                &entry_dek,
                hint,
                kdf_parameters,
                replacement_password,
                random,
            )?;
            (descriptor, wrapped_dek, hint_changed)
        }
        EntryProtectionChangeV1::DisableSecondaryPassword {
            current_secondary_password,
        } => {
            let EntryProtectionDescriptorV1::SecondaryPassword(current_descriptor) =
                &parts.protection
            else {
                return Err(VaultMutationErrorV1::ProtectionModeMismatch);
            };
            let current_secondary_key = derive_secondary_password_key(
                &current_secondary_password,
                current_descriptor.kdf_salt(),
                current_descriptor.kdf_parameters(),
            )
            .map_err(VaultMutationErrorV1::Cryptographic)?;
            let entry_dek = open_protected_entry_dek_v1(
                root_key,
                &current_secondary_key,
                vault_id,
                entry_id,
                &parts.wrapped_dek,
            )
            .map_err(VaultMutationErrorV1::EntryCryptographic)?;
            let wrapped_dek =
                wrap_standard_entry_dek_v1(root_key, vault_id, entry_id, &entry_dek, random)
                    .map_err(VaultMutationErrorV1::EntryCryptographic)?;
            (EntryProtectionDescriptorV1::Standard, wrapped_dek, true)
        }
    };

    let mut changed_fields = AuditChangedFieldsV1::PROTECTION;
    if hint_changed {
        changed_fields = changed_fields.union(AuditChangedFieldsV1::SECONDARY_HINT);
    }
    let audit_name = parts.name.clone();
    entries.push(
        EncryptedEntryV1::new(
            entry_id,
            parts.created_at_unix_millis,
            timestamp_unix_millis,
            parts.name,
            parts.username,
            parts.url_text,
            parts.notes,
            parts.tags,
            protection,
            wrapped_dek,
            parts.secret_blob,
            parts.history_snapshots,
        )
        .map_err(VaultMutationErrorV1::Payload)?,
    );
    append_entry_audit(
        root_key,
        vault_id,
        &mut audit_events,
        audit_event_id,
        timestamp_unix_millis,
        AuditEventTypeV1::EntryModified,
        entry_id,
        audit_name,
        changed_fields,
    )?;
    finish_candidate(
        container,
        master_password,
        root_key,
        vault_id,
        settings,
        entries,
        audit_events,
        random,
    )
}

/// Builds a one-revision-newer cryptographic-deletion candidate.
///
/// The target entry, wrapped DEK, current secret ciphertext, secondary descriptor, and all history
/// ciphertexts are absent from the candidate. The audit tombstone retains only the entry ID/name.
#[allow(clippy::too_many_arguments)]
pub fn prepare_delete_entry_v1<R>(
    container: &[u8],
    master_password: &SecretBytes,
    entry_id: EntryId,
    timestamp_unix_millis: u64,
    credential: EntryModificationCredentialV1,
    audit_event_id: AuditEventId,
    random: &mut R,
) -> Result<Vec<u8>, VaultMutationErrorV1>
where
    R: CryptographicRandomSource,
{
    let opened =
        open_structured_vault_v1(container, master_password).map_err(VaultMutationErrorV1::Open)?;
    prepare_delete_entry_from_authenticated_open_v1(
        container,
        &opened,
        entry_id,
        timestamp_unix_millis,
        credential,
        audit_event_id,
        random,
    )
}

/// Builds a cryptographic-deletion candidate from the authenticated root context retained by the
/// unlocked application session. Protected entries require their current secondary password.
#[allow(clippy::too_many_arguments)]
pub fn prepare_delete_entry_from_authenticated_open_v1<R>(
    container: &[u8],
    authenticated: &OpenedStructuredVaultV1,
    entry_id: EntryId,
    timestamp_unix_millis: u64,
    credential: EntryModificationCredentialV1,
    audit_event_id: AuditEventId,
    random: &mut R,
) -> Result<Vec<u8>, VaultMutationErrorV1>
where
    R: CryptographicRandomSource,
{
    if entry_id.is_zero() {
        return Err(VaultMutationErrorV1::InvalidEntryId);
    }
    if timestamp_unix_millis == 0 {
        return Err(VaultMutationErrorV1::InvalidTimestamp);
    }
    let encoded_payload =
        encode_payload_v1(authenticated.payload()).map_err(VaultMutationErrorV1::Payload)?;
    let payload =
        crate::decode_payload_v1(&encoded_payload).map_err(VaultMutationErrorV1::Payload)?;
    let (settings, mut entries, mut audit_events) = payload.into_parts();
    let position = entries
        .iter()
        .position(|entry| entry.entry_id() == entry_id)
        .ok_or(VaultMutationErrorV1::EntryNotFound)?;
    let deleted = entries.remove(position).into_parts();
    if timestamp_unix_millis < deleted.updated_at_unix_millis {
        return Err(VaultMutationErrorV1::InvalidTimestamp);
    }
    let opened_vault = authenticated.opened_vault();
    let vault_id = opened_vault.vault_id();
    let root_key = opened_vault.root_key();
    let _verified_entry_dek = open_entry_dek(root_key, vault_id, &deleted, credential)?;
    let audit_name = deleted.name;
    append_entry_audit(
        root_key,
        vault_id,
        &mut audit_events,
        audit_event_id,
        timestamp_unix_millis,
        AuditEventTypeV1::EntryDeleted,
        entry_id,
        audit_name,
        AuditChangedFieldsV1::NONE,
    )?;
    finish_candidate_from_authenticated_open(
        container,
        authenticated,
        settings,
        entries,
        audit_events,
        random,
    )
}

/// Builds a settings-only candidate and appends a value-free global audit event.
///
/// Changing the history policy does not silently delete existing snapshots; pruning is explicit or
/// occurs during a later password replacement under the new policy.
#[allow(clippy::too_many_arguments)]
pub fn prepare_change_settings_v1<R>(
    container: &[u8],
    master_password: &SecretBytes,
    new_settings: VaultSettingsV1,
    timestamp_unix_millis: u64,
    audit_event_id: AuditEventId,
    random: &mut R,
) -> Result<Vec<u8>, VaultMutationErrorV1>
where
    R: CryptographicRandomSource,
{
    let opened =
        open_structured_vault_v1(container, master_password).map_err(VaultMutationErrorV1::Open)?;
    prepare_change_settings_from_authenticated_open_v1(
        container,
        &opened,
        new_settings,
        timestamp_unix_millis,
        audit_event_id,
        random,
    )
}

/// Builds a settings-only candidate from an authenticated root context without retaining or
/// requesting the master password again.
pub fn prepare_change_settings_from_authenticated_open_v1<R>(
    container: &[u8],
    authenticated: &OpenedStructuredVaultV1,
    new_settings: VaultSettingsV1,
    timestamp_unix_millis: u64,
    audit_event_id: AuditEventId,
    random: &mut R,
) -> Result<Vec<u8>, VaultMutationErrorV1>
where
    R: CryptographicRandomSource,
{
    if timestamp_unix_millis == 0 {
        return Err(VaultMutationErrorV1::InvalidTimestamp);
    }
    let encoded_payload =
        encode_payload_v1(authenticated.payload()).map_err(VaultMutationErrorV1::Payload)?;
    let payload =
        crate::decode_payload_v1(&encoded_payload).map_err(VaultMutationErrorV1::Payload)?;
    let (current_settings, entries, mut audit_events) = payload.into_parts();
    let changed_fields = new_settings.changed_fields_from(current_settings);
    if changed_fields.is_empty() {
        return Err(VaultMutationErrorV1::NoChanges);
    }
    let opened_vault = authenticated.opened_vault();
    let vault_id = opened_vault.vault_id();
    let root_key = opened_vault.root_key();
    let event = create_next_audit_event_v1(
        &derive_audit_key(root_key, vault_id).map_err(VaultMutationErrorV1::Cryptographic)?,
        audit_events.last(),
        audit_event_id,
        timestamp_unix_millis,
        AuditEventTypeV1::SettingsChanged,
        None,
        None,
        changed_fields,
    )
    .map_err(VaultMutationErrorV1::Audit)?;
    audit_events.push(event);
    finish_candidate_from_authenticated_open(
        container,
        authenticated,
        new_settings,
        entries,
        audit_events,
        random,
    )
}

/// Builds a candidate that explicitly removes one or all encrypted history snapshots.
///
/// A protected entry must authenticate its secondary password even though the deleted ciphertexts
/// are never opened. The audit event records only that the history field changed.
#[allow(clippy::too_many_arguments)]
pub fn prepare_prune_entry_history_v1<R>(
    container: &[u8],
    master_password: &SecretBytes,
    entry_id: EntryId,
    selection: HistoryPruneSelectionV1,
    credential: EntryModificationCredentialV1,
    timestamp_unix_millis: u64,
    audit_event_id: AuditEventId,
    random: &mut R,
) -> Result<Vec<u8>, VaultMutationErrorV1>
where
    R: CryptographicRandomSource,
{
    let opened =
        open_structured_vault_v1(container, master_password).map_err(VaultMutationErrorV1::Open)?;
    prepare_prune_entry_history_from_authenticated_open_v1(
        container,
        &opened,
        entry_id,
        selection,
        credential,
        timestamp_unix_millis,
        audit_event_id,
        random,
    )
}

/// Builds a history-pruning candidate from the retained authenticated root context.
#[allow(clippy::too_many_arguments)]
pub fn prepare_prune_entry_history_from_authenticated_open_v1<R>(
    container: &[u8],
    authenticated: &OpenedStructuredVaultV1,
    entry_id: EntryId,
    selection: HistoryPruneSelectionV1,
    credential: EntryModificationCredentialV1,
    timestamp_unix_millis: u64,
    audit_event_id: AuditEventId,
    random: &mut R,
) -> Result<Vec<u8>, VaultMutationErrorV1>
where
    R: CryptographicRandomSource,
{
    if entry_id.is_zero() {
        return Err(VaultMutationErrorV1::InvalidEntryId);
    }
    if timestamp_unix_millis == 0 {
        return Err(VaultMutationErrorV1::InvalidTimestamp);
    }
    let encoded_payload =
        encode_payload_v1(authenticated.payload()).map_err(VaultMutationErrorV1::Payload)?;
    let payload =
        crate::decode_payload_v1(&encoded_payload).map_err(VaultMutationErrorV1::Payload)?;
    let (settings, mut entries, mut audit_events) = payload.into_parts();
    let position = entries
        .iter()
        .position(|entry| entry.entry_id() == entry_id)
        .ok_or(VaultMutationErrorV1::EntryNotFound)?;
    let mut parts = entries.remove(position).into_parts();
    if timestamp_unix_millis < parts.updated_at_unix_millis {
        return Err(VaultMutationErrorV1::InvalidTimestamp);
    }
    let opened_vault = authenticated.opened_vault();
    let vault_id = opened_vault.vault_id();
    let root_key = opened_vault.root_key();
    let _entry_dek = open_entry_dek(root_key, vault_id, &parts, credential)?;
    match selection {
        HistoryPruneSelectionV1::One(history_id) => {
            let history_position = parts
                .history_snapshots
                .iter()
                .position(|snapshot| snapshot.history_id() == history_id)
                .ok_or(VaultMutationErrorV1::HistoryNotFound)?;
            parts.history_snapshots.remove(history_position);
        }
        HistoryPruneSelectionV1::All => {
            if parts.history_snapshots.is_empty() {
                return Err(VaultMutationErrorV1::NoChanges);
            }
            parts.history_snapshots.clear();
        }
    }
    let audit_name = parts.name.clone();
    entries.push(
        EncryptedEntryV1::new(
            parts.entry_id,
            parts.created_at_unix_millis,
            timestamp_unix_millis,
            parts.name,
            parts.username,
            parts.url_text,
            parts.notes,
            parts.tags,
            parts.protection,
            parts.wrapped_dek,
            parts.secret_blob,
            parts.history_snapshots,
        )
        .map_err(VaultMutationErrorV1::Payload)?,
    );
    append_entry_audit(
        root_key,
        vault_id,
        &mut audit_events,
        audit_event_id,
        timestamp_unix_millis,
        AuditEventTypeV1::HistoryPruned,
        entry_id,
        audit_name,
        AuditChangedFieldsV1::HISTORY,
    )?;
    finish_candidate_from_authenticated_open(
        container,
        authenticated,
        settings,
        entries,
        audit_events,
        random,
    )
}

/// Builds a candidate that restores one authenticated history snapshot as the current password.
///
/// The selected snapshot is removed from history. If history is currently enabled, the replaced
/// current password is saved as a new `HistoryRestore` snapshot under `replacement_history_id`.
#[allow(clippy::too_many_arguments)]
pub fn prepare_restore_entry_history_v1<R>(
    container: &[u8],
    master_password: &SecretBytes,
    entry_id: EntryId,
    selected_history_id: HistoryId,
    replacement_history_id: Option<HistoryId>,
    credential: EntryModificationCredentialV1,
    timestamp_unix_millis: u64,
    audit_event_id: AuditEventId,
    prune_audit_event_id: Option<AuditEventId>,
    random: &mut R,
) -> Result<Vec<u8>, VaultMutationErrorV1>
where
    R: CryptographicRandomSource,
{
    let opened =
        open_structured_vault_v1(container, master_password).map_err(VaultMutationErrorV1::Open)?;
    prepare_restore_entry_history_from_authenticated_open_v1(
        container,
        &opened,
        entry_id,
        selected_history_id,
        replacement_history_id,
        credential,
        timestamp_unix_millis,
        audit_event_id,
        prune_audit_event_id,
        random,
    )
}

/// Builds a history-restore candidate from the retained authenticated root context.
#[allow(clippy::too_many_arguments)]
pub fn prepare_restore_entry_history_from_authenticated_open_v1<R>(
    container: &[u8],
    authenticated: &OpenedStructuredVaultV1,
    entry_id: EntryId,
    selected_history_id: HistoryId,
    replacement_history_id: Option<HistoryId>,
    credential: EntryModificationCredentialV1,
    timestamp_unix_millis: u64,
    audit_event_id: AuditEventId,
    prune_audit_event_id: Option<AuditEventId>,
    random: &mut R,
) -> Result<Vec<u8>, VaultMutationErrorV1>
where
    R: CryptographicRandomSource,
{
    if entry_id.is_zero() {
        return Err(VaultMutationErrorV1::InvalidEntryId);
    }
    if selected_history_id.is_zero() {
        return Err(VaultMutationErrorV1::HistoryNotFound);
    }
    if timestamp_unix_millis == 0 {
        return Err(VaultMutationErrorV1::InvalidTimestamp);
    }
    let encoded_payload =
        encode_payload_v1(authenticated.payload()).map_err(VaultMutationErrorV1::Payload)?;
    let payload =
        crate::decode_payload_v1(&encoded_payload).map_err(VaultMutationErrorV1::Payload)?;
    let (settings, mut entries, mut audit_events) = payload.into_parts();
    let position = entries
        .iter()
        .position(|entry| entry.entry_id() == entry_id)
        .ok_or(VaultMutationErrorV1::EntryNotFound)?;
    let mut parts = entries.remove(position).into_parts();
    if timestamp_unix_millis < parts.updated_at_unix_millis {
        return Err(VaultMutationErrorV1::InvalidTimestamp);
    }
    let opened_vault = authenticated.opened_vault();
    let vault_id = opened_vault.vault_id();
    let root_key = opened_vault.root_key();
    let entry_dek = open_entry_dek(root_key, vault_id, &parts, credential)?;
    let selected_position = parts
        .history_snapshots
        .iter()
        .position(|snapshot| snapshot.history_id() == selected_history_id)
        .ok_or(VaultMutationErrorV1::HistoryNotFound)?;
    let selected = parts.history_snapshots.remove(selected_position);
    let restored_secret =
        crate::open_history_entry_secret_v1(&entry_dek, vault_id, entry_id, &selected)
            .map_err(VaultMutationErrorV1::EntryCryptographic)?;
    let mut pruned_count = 0_usize;
    match settings.history_policy() {
        PasswordHistoryPolicyV1::Disabled => {
            if replacement_history_id.is_some() {
                return Err(VaultMutationErrorV1::UnexpectedHistoryId);
            }
            if prune_audit_event_id.is_some() {
                return Err(VaultMutationErrorV1::UnexpectedHistoryPruneAuditId);
            }
        }
        policy @ PasswordHistoryPolicyV1::Enabled { .. } => {
            let replacement_history_id =
                replacement_history_id.ok_or(VaultMutationErrorV1::HistoryIdRequired)?;
            if replacement_history_id == selected_history_id
                || parts
                    .history_snapshots
                    .iter()
                    .any(|snapshot| snapshot.history_id() == replacement_history_id)
            {
                return Err(VaultMutationErrorV1::DuplicateHistoryId);
            }
            let current_secret =
                open_current_entry_secret_v1(&entry_dek, vault_id, entry_id, &parts.secret_blob)
                    .map_err(VaultMutationErrorV1::EntryCryptographic)?;
            parts.history_snapshots.push(
                seal_history_entry_secret_v1(
                    &entry_dek,
                    vault_id,
                    entry_id,
                    replacement_history_id,
                    timestamp_unix_millis,
                    HistoryReasonV1::HistoryRestore,
                    &current_secret.into_confirmed(),
                    random,
                )
                .map_err(VaultMutationErrorV1::EntryCryptographic)?,
            );
            pruned_count =
                apply_history_policy(&mut parts.history_snapshots, policy, timestamp_unix_millis);
            if pruned_count == 0 && prune_audit_event_id.is_some() {
                return Err(VaultMutationErrorV1::UnexpectedHistoryPruneAuditId);
            }
            if pruned_count > 0 && prune_audit_event_id.is_none() {
                return Err(VaultMutationErrorV1::HistoryPruneAuditIdRequired);
            }
        }
    }
    let restored_blob =
        seal_current_entry_secret_v1(&entry_dek, vault_id, entry_id, &restored_secret, random)
            .map_err(VaultMutationErrorV1::EntryCryptographic)?;
    let audit_name = parts.name.clone();
    entries.push(
        EncryptedEntryV1::new(
            parts.entry_id,
            parts.created_at_unix_millis,
            timestamp_unix_millis,
            parts.name,
            parts.username,
            parts.url_text,
            parts.notes,
            parts.tags,
            parts.protection,
            parts.wrapped_dek,
            restored_blob,
            parts.history_snapshots,
        )
        .map_err(VaultMutationErrorV1::Payload)?,
    );
    append_entry_audit(
        root_key,
        vault_id,
        &mut audit_events,
        audit_event_id,
        timestamp_unix_millis,
        AuditEventTypeV1::EntryModified,
        entry_id,
        audit_name.clone(),
        AuditChangedFieldsV1::PASSWORD.union(AuditChangedFieldsV1::HISTORY),
    )?;
    if pruned_count > 0 {
        append_entry_audit(
            root_key,
            vault_id,
            &mut audit_events,
            prune_audit_event_id.ok_or(VaultMutationErrorV1::HistoryPruneAuditIdRequired)?,
            timestamp_unix_millis,
            AuditEventTypeV1::HistoryPruned,
            entry_id,
            audit_name,
            AuditChangedFieldsV1::HISTORY,
        )?;
    }
    finish_candidate_from_authenticated_open(
        container,
        authenticated,
        settings,
        entries,
        audit_events,
        random,
    )
}

/// Restores authenticated settings and entries from a recovery container as a new current
/// revision while preserving the current audit chain.
///
/// Both containers must have the same vault ID and root key. The returned candidate uses the
/// current master password and increments the current revision; it never installs an older raw
/// container or discards audit events recorded after the recovery version.
#[allow(clippy::too_many_arguments)]
pub fn prepare_restore_vault_from_recovery_v1<R>(
    current_container: &[u8],
    current_master_password: &SecretBytes,
    recovery_container: &[u8],
    recovery_master_password: &SecretBytes,
    timestamp_unix_millis: u64,
    audit_event_id: AuditEventId,
    random: &mut R,
) -> Result<Vec<u8>, VaultMutationErrorV1>
where
    R: CryptographicRandomSource,
{
    if timestamp_unix_millis == 0 {
        return Err(VaultMutationErrorV1::InvalidTimestamp);
    }
    let current = open_structured_vault_v1(current_container, current_master_password)
        .map_err(VaultMutationErrorV1::Open)?;
    let recovery = open_structured_vault_v1(recovery_container, recovery_master_password)
        .map_err(VaultMutationErrorV1::RecoveryOpen)?;
    if current.opened_vault().vault_id() != recovery.opened_vault().vault_id() {
        return Err(VaultMutationErrorV1::RecoveryVaultIdentityMismatch);
    }
    if !secret_keys_match(
        current.opened_vault().root_key(),
        recovery.opened_vault().root_key(),
    )
    .map_err(VaultMutationErrorV1::Cryptographic)?
    {
        return Err(VaultMutationErrorV1::RecoveryRootKeyMismatch);
    }

    let (current_vault, current_payload) = current.into_parts();
    let (_current_settings, _current_entries, mut current_audit_events) =
        current_payload.into_parts();
    let (_recovery_vault, recovery_payload) = recovery.into_parts();
    let (recovery_settings, recovery_entries, _recovery_audit_events) =
        recovery_payload.into_parts();
    let vault_id = current_vault.vault_id();
    let root_key = current_vault.root_key();
    let event = create_next_audit_event_v1(
        &derive_audit_key(root_key, vault_id).map_err(VaultMutationErrorV1::Cryptographic)?,
        current_audit_events.last(),
        audit_event_id,
        timestamp_unix_millis,
        AuditEventTypeV1::RecoveryRestored,
        None,
        None,
        AuditChangedFieldsV1::VAULT_CONTENTS,
    )
    .map_err(VaultMutationErrorV1::Audit)?;
    current_audit_events.push(event);
    finish_candidate(
        current_container,
        current_master_password,
        root_key,
        vault_id,
        recovery_settings,
        recovery_entries,
        current_audit_events,
        random,
    )
}

fn open_entry_dek(
    root_key: &SecretKey,
    vault_id: VaultId,
    parts: &EncryptedEntryPartsV1,
    credential: EntryModificationCredentialV1,
) -> Result<SecretKey, VaultMutationErrorV1> {
    match (&parts.protection, credential) {
        (EntryProtectionDescriptorV1::Standard, EntryModificationCredentialV1::Standard) => {
            open_standard_entry_dek_v1(root_key, vault_id, parts.entry_id, &parts.wrapped_dek)
                .map_err(VaultMutationErrorV1::EntryCryptographic)
        }
        (
            EntryProtectionDescriptorV1::Standard,
            EntryModificationCredentialV1::SecondaryPassword(_),
        ) => Err(VaultMutationErrorV1::UnexpectedSecondaryPassword),
        (
            EntryProtectionDescriptorV1::SecondaryPassword(_),
            EntryModificationCredentialV1::Standard,
        ) => Err(VaultMutationErrorV1::SecondaryPasswordRequired),
        (
            EntryProtectionDescriptorV1::SecondaryPassword(descriptor),
            EntryModificationCredentialV1::SecondaryPassword(password),
        ) => {
            let secondary_key = derive_secondary_password_key(
                &password,
                descriptor.kdf_salt(),
                descriptor.kdf_parameters(),
            )
            .map_err(VaultMutationErrorV1::Cryptographic)?;
            open_protected_entry_dek_v1(
                root_key,
                &secondary_key,
                vault_id,
                parts.entry_id,
                &parts.wrapped_dek,
            )
            .map_err(VaultMutationErrorV1::EntryCryptographic)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn wrap_entry_dek_with_secondary<R>(
    root_key: &SecretKey,
    vault_id: VaultId,
    entry_id: EntryId,
    entry_dek: &SecretKey,
    hint: String,
    kdf_parameters: KdfParameters,
    secondary_password: &SecretBytes,
    random: &mut R,
) -> Result<(EntryProtectionDescriptorV1, AeadBlob), VaultMutationErrorV1>
where
    R: CryptographicRandomSource,
{
    if secondary_password.expose_secret().is_empty() {
        return Err(VaultMutationErrorV1::EmptySecondaryPassword);
    }
    validate_text(&hint, MAX_SECONDARY_HINT_LENGTH, false)
        .map_err(VaultMutationErrorV1::Payload)?;
    let mut salt = [0_u8; ARGON2_SALT_LENGTH];
    random
        .fill_bytes(&mut salt)
        .map_err(|_| VaultMutationErrorV1::Cryptographic(CryptoError::RandomSourceFailed))?;
    if salt.iter().all(|byte| *byte == 0) {
        return Err(VaultMutationErrorV1::Cryptographic(
            CryptoError::RandomSourceFailed,
        ));
    }
    let secondary_key = derive_secondary_password_key(secondary_password, &salt, kdf_parameters)
        .map_err(VaultMutationErrorV1::Cryptographic)?;
    let wrapped_dek = wrap_protected_entry_dek_v1(
        root_key,
        &secondary_key,
        vault_id,
        entry_id,
        entry_dek,
        random,
    )
    .map_err(VaultMutationErrorV1::EntryCryptographic)?;
    let descriptor = SecondaryPasswordDescriptorV1::new(hint, kdf_parameters, salt)
        .map_err(VaultMutationErrorV1::Payload)?;
    Ok((
        EntryProtectionDescriptorV1::SecondaryPassword(descriptor),
        wrapped_dek,
    ))
}

fn metadata_changed_fields(
    previous: &EncryptedEntryPartsV1,
    next: &EntryMetadataV1,
) -> AuditChangedFieldsV1 {
    let mut changed = AuditChangedFieldsV1::NONE;
    if previous.name != next.name {
        changed = changed.union(AuditChangedFieldsV1::NAME);
    }
    if previous.username != next.username {
        changed = changed.union(AuditChangedFieldsV1::USERNAME);
    }
    if previous.url_text != next.url_text {
        changed = changed.union(AuditChangedFieldsV1::URL_TEXT);
    }
    if previous.notes != next.notes {
        changed = changed.union(AuditChangedFieldsV1::NOTES);
    }
    if previous.tags != next.tags {
        changed = changed.union(AuditChangedFieldsV1::TAGS);
    }
    changed
}

fn apply_history_policy(
    histories: &mut Vec<crate::EncryptedHistoryV1>,
    policy: PasswordHistoryPolicyV1,
    now_unix_millis: u64,
) -> usize {
    let original_length = histories.len();
    let PasswordHistoryPolicyV1::Enabled {
        max_versions,
        max_age_days,
    } = policy
    else {
        return 0;
    };
    if max_age_days != 0 {
        let maximum_age = u64::from(max_age_days).saturating_mul(MILLIS_PER_DAY);
        let cutoff = now_unix_millis.saturating_sub(maximum_age);
        histories.retain(|snapshot| snapshot.created_at_unix_millis() >= cutoff);
    }
    histories.sort_unstable_by_key(|snapshot| {
        Reverse((snapshot.created_at_unix_millis(), snapshot.history_id()))
    });
    histories.truncate(usize::from(max_versions));
    original_length.saturating_sub(histories.len())
}

#[allow(clippy::too_many_arguments)]
fn append_entry_audit(
    root_key: &SecretKey,
    vault_id: VaultId,
    events: &mut Vec<AuditEventV1>,
    audit_event_id: AuditEventId,
    timestamp_unix_millis: u64,
    event_type: AuditEventTypeV1,
    entry_id: EntryId,
    entry_name: String,
    changed_fields: AuditChangedFieldsV1,
) -> Result<(), VaultMutationErrorV1> {
    let audit_key =
        derive_audit_key(root_key, vault_id).map_err(VaultMutationErrorV1::Cryptographic)?;
    let event = create_next_audit_event_v1(
        &audit_key,
        events.last(),
        audit_event_id,
        timestamp_unix_millis,
        event_type,
        Some(entry_id),
        Some(entry_name),
        changed_fields,
    )
    .map_err(VaultMutationErrorV1::Audit)?;
    events.push(event);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn finish_candidate<R>(
    container: &[u8],
    master_password: &SecretBytes,
    root_key: &SecretKey,
    vault_id: VaultId,
    settings: VaultSettingsV1,
    entries: Vec<EncryptedEntryV1>,
    audit_events: Vec<AuditEventV1>,
    random: &mut R,
) -> Result<Vec<u8>, VaultMutationErrorV1>
where
    R: CryptographicRandomSource,
{
    let audit_key =
        derive_audit_key(root_key, vault_id).map_err(VaultMutationErrorV1::Cryptographic)?;
    verify_audit_chain_v1(&audit_key, &audit_events).map_err(VaultMutationErrorV1::Audit)?;
    let payload = VaultPayloadV1::with_settings(settings, entries, audit_events)
        .map_err(VaultMutationErrorV1::Payload)?;
    let encoded = encode_payload_v1(&payload).map_err(VaultMutationErrorV1::Payload)?;
    replace_vault_payload_v1(
        container,
        master_password,
        &SecretBytes::new(encoded),
        random,
    )
    .map_err(VaultMutationErrorV1::Container)
}

fn finish_candidate_from_authenticated_open<R>(
    container: &[u8],
    authenticated: &OpenedStructuredVaultV1,
    settings: VaultSettingsV1,
    entries: Vec<EncryptedEntryV1>,
    audit_events: Vec<AuditEventV1>,
    random: &mut R,
) -> Result<Vec<u8>, VaultMutationErrorV1>
where
    R: CryptographicRandomSource,
{
    let opened_vault = authenticated.opened_vault();
    let audit_key = derive_audit_key(opened_vault.root_key(), opened_vault.vault_id())
        .map_err(VaultMutationErrorV1::Cryptographic)?;
    verify_audit_chain_v1(&audit_key, &audit_events).map_err(VaultMutationErrorV1::Audit)?;
    let payload = VaultPayloadV1::with_settings(settings, entries, audit_events)
        .map_err(VaultMutationErrorV1::Payload)?;
    let encoded = encode_payload_v1(&payload).map_err(VaultMutationErrorV1::Payload)?;
    replace_vault_payload_with_authenticated_root_v1(
        container,
        opened_vault,
        &SecretBytes::new(encoded),
        random,
    )
    .map_err(VaultMutationErrorV1::Container)
}

fn validate_text(
    value: &str,
    maximum_length: usize,
    required: bool,
) -> Result<(), PayloadFormatError> {
    if required && value.is_empty() {
        return Err(PayloadFormatError::EmptyRequiredText);
    }
    if value.len() > maximum_length {
        return Err(PayloadFormatError::TextTooLong);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use mmp_crypto::{
        KDF_MIN_ITERATIONS, KDF_MIN_MEMORY_KIB, KdfParameters, SecretBytes, SecretKey,
        derive_secondary_password_key,
    };
    use mmp_domain::{
        AuditEventId, CryptographicRandomError, CryptographicRandomSource, EntryId, HistoryId,
    };

    use super::{
        ENTRY_CREDENTIAL_FILE_TAG_PREFIX, EntryMetadataV1, EntryModificationCredentialV1,
        EntryProtectionChangeV1, HistoryPruneSelectionV1, NewEntryProtectionV1,
        PasswordReplacementV1, VaultMutationErrorV1, prepare_change_entry_protection_v1,
        prepare_change_settings_v1, prepare_create_entry_v1, prepare_delete_entry_v1,
        prepare_modify_entry_v1, prepare_prune_entry_history_v1, prepare_restore_entry_history_v1,
        prepare_restore_vault_from_recovery_v1,
    };
    use crate::{
        AuditChangedFieldsV1, AuditEventTypeV1, EncryptedEntryV1, EntryCryptographicError,
        EntryProtectionDescriptorV1, EntrySecretV1, HistoryReasonV1, OpenedStructuredVaultV1,
        PasswordHistoryPolicyV1, PayloadFormatError, ThemeModeV1, VaultPayloadV1, VaultSettingsV1,
        create_structured_vault_v1, open_current_entry_secret_v1, open_history_entry_secret_v1,
        open_protected_entry_dek_v1, open_standard_entry_dek_v1, open_structured_vault_v1,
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

    fn secret(value: &str) -> EntrySecretV1 {
        EntrySecretV1::new(SecretBytes::from_utf8(value.to_owned()), None)
            .unwrap_or_else(|error| panic!("test secret rejected: {error:?}"))
    }

    fn metadata(name: &str) -> EntryMetadataV1 {
        EntryMetadataV1::new(
            name.to_owned(),
            "synthetic-user".to_owned(),
            "https://example.invalid/synthetic".to_owned(),
            "public synthetic note".to_owned(),
            vec!["test".to_owned(), "offline".to_owned()],
        )
        .unwrap_or_else(|error| panic!("test metadata rejected: {error:?}"))
    }

    #[test]
    fn credential_file_marker_is_replaced_cleared_and_validated() {
        let mut metadata = metadata("file entry");
        metadata
            .set_credential_file_name(Some("github-recovery-codes.txt".to_owned()))
            .unwrap_or_else(|error| panic!("credential file marker rejected: {error:?}"));
        assert!(
            metadata
                .tags
                .iter()
                .any(|tag| tag.ends_with("github-recovery-codes.txt"))
        );

        metadata
            .set_credential_file_name(Some("replacement.txt".to_owned()))
            .unwrap_or_else(|error| panic!("replacement marker rejected: {error:?}"));
        assert_eq!(
            metadata
                .tags
                .iter()
                .filter(|tag| tag.starts_with(ENTRY_CREDENTIAL_FILE_TAG_PREFIX))
                .count(),
            1
        );
        assert_eq!(
            metadata.set_credential_file_name(Some("../unsafe.txt".to_owned())),
            Err(PayloadFormatError::InvalidCredentialFileName)
        );
        assert!(
            metadata
                .tags
                .iter()
                .any(|tag| tag.ends_with("replacement.txt"))
        );
        metadata
            .set_credential_file_name(None)
            .unwrap_or_else(|error| panic!("credential marker clear failed: {error:?}"));
        assert!(
            metadata
                .tags
                .iter()
                .all(|tag| !tag.starts_with(ENTRY_CREDENTIAL_FILE_TAG_PREFIX))
        );
    }

    fn initial_vault(password: &SecretBytes, settings: VaultSettingsV1, seed: u8) -> Vec<u8> {
        let payload = VaultPayloadV1::with_settings(settings, Vec::new(), Vec::new())
            .unwrap_or_else(|error| panic!("initial payload rejected: {error:?}"));
        create_structured_vault_v1(
            password,
            &payload,
            minimum_parameters(),
            &mut SyntheticRandom(seed),
        )
        .unwrap_or_else(|error| panic!("initial vault creation failed: {error:?}"))
    }

    fn assert_entry_ciphertexts_unchanged(before: &EncryptedEntryV1, after: &EncryptedEntryV1) {
        assert_eq!(before.secret_blob(), after.secret_blob());
        assert_eq!(
            before.history_snapshots().len(),
            after.history_snapshots().len()
        );
        for (before_history, after_history) in before
            .history_snapshots()
            .iter()
            .zip(after.history_snapshots())
        {
            assert_eq!(before_history.history_id(), after_history.history_id());
            assert_eq!(
                before_history.created_at_unix_millis(),
                after_history.created_at_unix_millis()
            );
            assert_eq!(before_history.reason(), after_history.reason());
            assert_eq!(before_history.secret_blob(), after_history.secret_blob());
        }
    }

    fn open_test_protected_dek(
        opened: &OpenedStructuredVaultV1,
        secondary_password: &str,
    ) -> Result<SecretKey, EntryCryptographicError> {
        let entry = &opened.payload().entries()[0];
        let EntryProtectionDescriptorV1::SecondaryPassword(descriptor) = entry.protection() else {
            panic!("test entry is not secondary protected")
        };
        let secondary_key = derive_secondary_password_key(
            &SecretBytes::from_utf8(secondary_password.to_owned()),
            descriptor.kdf_salt(),
            descriptor.kdf_parameters(),
        )
        .unwrap_or_else(|error| panic!("test secondary derivation failed: {error:?}"));
        open_protected_entry_dek_v1(
            opened.opened_vault().root_key(),
            &secondary_key,
            opened.opened_vault().vault_id(),
            entry.entry_id(),
            entry.wrapped_dek(),
        )
    }

    #[test]
    fn standard_create_modify_and_delete_are_audited_revision_candidates() {
        let master = SecretBytes::from_utf8("public synthetic master".to_owned());
        let initial = initial_vault(&master, VaultSettingsV1::default(), 0x11);
        let created = prepare_create_entry_v1(
            &initial,
            &master,
            EntryId::from_u128(1),
            1_700_000_000_001,
            metadata("synthetic entry"),
            secret("synthetic password one"),
            NewEntryProtectionV1::Standard,
            AuditEventId::from_u128(11),
            &mut SyntheticRandom(0x21),
        )
        .unwrap_or_else(|error| panic!("create candidate failed: {error:?}"));
        let opened_created = open_structured_vault_v1(&created, &master)
            .unwrap_or_else(|error| panic!("created candidate did not open: {error:?}"));
        assert_eq!(opened_created.opened_vault().revision(), 2);
        assert_eq!(opened_created.payload().entries().len(), 1);
        assert_eq!(
            opened_created.payload().audit_events()[0].event_type(),
            AuditEventTypeV1::EntryCreated
        );
        let entry = &opened_created.payload().entries()[0];
        let dek = open_standard_entry_dek_v1(
            opened_created.opened_vault().root_key(),
            opened_created.opened_vault().vault_id(),
            entry.entry_id(),
            entry.wrapped_dek(),
        )
        .unwrap_or_else(|error| panic!("created DEK did not open: {error:?}"));
        let opened_secret = open_current_entry_secret_v1(
            &dek,
            opened_created.opened_vault().vault_id(),
            entry.entry_id(),
            entry.secret_blob(),
        )
        .unwrap_or_else(|error| panic!("created secret did not open: {error:?}"));
        assert_eq!(
            opened_secret.password().expose_secret(),
            b"synthetic password one"
        );

        let duplicate = prepare_create_entry_v1(
            &created,
            &master,
            EntryId::from_u128(1),
            1_700_000_000_002,
            metadata("duplicate"),
            secret("synthetic duplicate"),
            NewEntryProtectionV1::Standard,
            AuditEventId::from_u128(12),
            &mut SyntheticRandom(0x31),
        );
        assert!(matches!(
            duplicate,
            Err(VaultMutationErrorV1::DuplicateEntryId)
        ));

        let modified = prepare_modify_entry_v1(
            &created,
            &master,
            EntryId::from_u128(1),
            1_700_000_000_003,
            metadata("renamed synthetic entry"),
            Some(PasswordReplacementV1::new(
                secret("synthetic password two"),
                None,
                HistoryReasonV1::ManualChange,
                None,
            )),
            EntryModificationCredentialV1::Standard,
            AuditEventId::from_u128(13),
            &mut SyntheticRandom(0x41),
        )
        .unwrap_or_else(|error| panic!("modify candidate failed: {error:?}"));
        let opened_modified = open_structured_vault_v1(&modified, &master)
            .unwrap_or_else(|error| panic!("modified candidate did not open: {error:?}"));
        assert_eq!(opened_modified.opened_vault().revision(), 3);
        let modified_entry = &opened_modified.payload().entries()[0];
        assert_eq!(modified_entry.name(), "renamed synthetic entry");
        assert!(modified_entry.history_snapshots().is_empty());
        let modified_event = &opened_modified.payload().audit_events()[1];
        assert_eq!(modified_event.event_type(), AuditEventTypeV1::EntryModified);
        assert_eq!(
            modified_event.changed_fields(),
            AuditChangedFieldsV1::NAME.union(AuditChangedFieldsV1::PASSWORD)
        );

        let deleted = prepare_delete_entry_v1(
            &modified,
            &master,
            EntryId::from_u128(1),
            1_700_000_000_004,
            EntryModificationCredentialV1::Standard,
            AuditEventId::from_u128(14),
            &mut SyntheticRandom(0x51),
        )
        .unwrap_or_else(|error| panic!("delete candidate failed: {error:?}"));
        let opened_deleted = open_structured_vault_v1(&deleted, &master)
            .unwrap_or_else(|error| panic!("deleted candidate did not open: {error:?}"));
        assert_eq!(opened_deleted.opened_vault().revision(), 4);
        assert!(opened_deleted.payload().entries().is_empty());
        assert_eq!(opened_deleted.payload().audit_events().len(), 3);
        let tombstone = &opened_deleted.payload().audit_events()[2];
        assert_eq!(tombstone.event_type(), AuditEventTypeV1::EntryDeleted);
        assert_eq!(
            tombstone.entry_name_snapshot(),
            Some("renamed synthetic entry")
        );
        assert_eq!(tombstone.changed_fields(), AuditChangedFieldsV1::NONE);
    }

    #[test]
    fn protection_changes_rewrap_one_dek_without_reencrypting_secret_or_history() {
        let master = SecretBytes::from_utf8("public synthetic master".to_owned());
        let settings = VaultSettingsV1::new(
            ThemeModeV1::System,
            [0x46, 0x88, 0xbb],
            300,
            20,
            true,
            true,
            PasswordHistoryPolicyV1::enabled(2, 0)
                .unwrap_or_else(|error| panic!("history policy rejected: {error:?}")),
        )
        .unwrap_or_else(|error| panic!("test settings rejected: {error:?}"));
        let initial = initial_vault(&master, settings, 0x42);
        let created = prepare_create_entry_v1(
            &initial,
            &master,
            EntryId::from_u128(3),
            1_700_000_000_301,
            metadata("protection transition entry"),
            secret("transition password one"),
            NewEntryProtectionV1::Standard,
            AuditEventId::from_u128(401),
            &mut SyntheticRandom(0x43),
        )
        .unwrap_or_else(|error| panic!("standard create failed: {error:?}"));
        let with_history = prepare_modify_entry_v1(
            &created,
            &master,
            EntryId::from_u128(3),
            1_700_000_000_302,
            metadata("protection transition entry"),
            Some(PasswordReplacementV1::new(
                secret("transition password two"),
                Some(HistoryId::from_u128(501)),
                HistoryReasonV1::ManualChange,
                None,
            )),
            EntryModificationCredentialV1::Standard,
            AuditEventId::from_u128(402),
            &mut SyntheticRandom(0x44),
        )
        .unwrap_or_else(|error| panic!("history preparation failed: {error:?}"));
        let before = open_structured_vault_v1(&with_history, &master)
            .unwrap_or_else(|error| panic!("pre-transition vault did not open: {error:?}"));
        let before_entry = &before.payload().entries()[0];
        let original_dek = open_standard_entry_dek_v1(
            before.opened_vault().root_key(),
            before.opened_vault().vault_id(),
            before_entry.entry_id(),
            before_entry.wrapped_dek(),
        )
        .unwrap_or_else(|error| panic!("original standard DEK did not open: {error:?}"));

        let empty_enable = prepare_change_entry_protection_v1(
            &with_history,
            &master,
            EntryId::from_u128(3),
            EntryProtectionChangeV1::EnableSecondaryPassword {
                hint: String::new(),
                kdf_parameters: minimum_parameters(),
                secondary_password: SecretBytes::from_utf8(String::new()),
            },
            1_700_000_000_303,
            AuditEventId::from_u128(499),
            &mut SyntheticRandom(0x40),
        );
        assert!(matches!(
            empty_enable,
            Err(VaultMutationErrorV1::EmptySecondaryPassword)
        ));
        let zero_salt = prepare_change_entry_protection_v1(
            &with_history,
            &master,
            EntryId::from_u128(3),
            EntryProtectionChangeV1::EnableSecondaryPassword {
                hint: String::new(),
                kdf_parameters: minimum_parameters(),
                secondary_password: SecretBytes::from_utf8("transition secondary one".to_owned()),
            },
            1_700_000_000_303,
            AuditEventId::from_u128(499),
            &mut SyntheticRandom(0),
        );
        assert!(matches!(
            zero_salt,
            Err(VaultMutationErrorV1::Cryptographic(
                mmp_crypto::CryptoError::RandomSourceFailed
            ))
        ));

        let protected = prepare_change_entry_protection_v1(
            &with_history,
            &master,
            EntryId::from_u128(3),
            EntryProtectionChangeV1::EnableSecondaryPassword {
                hint: "public transition hint one".to_owned(),
                kdf_parameters: minimum_parameters(),
                secondary_password: SecretBytes::from_utf8("transition secondary one".to_owned()),
            },
            1_700_000_000_303,
            AuditEventId::from_u128(403),
            &mut SyntheticRandom(0x45),
        )
        .unwrap_or_else(|error| panic!("enable secondary protection failed: {error:?}"));
        let opened_protected = open_structured_vault_v1(&protected, &master)
            .unwrap_or_else(|error| panic!("protected vault did not open: {error:?}"));
        let protected_entry = &opened_protected.payload().entries()[0];
        assert_entry_ciphertexts_unchanged(before_entry, protected_entry);
        assert!(before_entry.wrapped_dek() != protected_entry.wrapped_dek());
        let protected_dek = open_test_protected_dek(&opened_protected, "transition secondary one")
            .unwrap_or_else(|error| panic!("new protected DEK did not open: {error:?}"));
        assert_eq!(protected_dek.expose_secret(), original_dek.expose_secret());
        assert_eq!(
            opened_protected.payload().audit_events()[2].changed_fields(),
            AuditChangedFieldsV1::PROTECTION.union(AuditChangedFieldsV1::SECONDARY_HINT)
        );
        assert_eq!(
            prepare_delete_entry_v1(
                &protected,
                &master,
                EntryId::from_u128(3),
                1_700_000_000_304,
                EntryModificationCredentialV1::Standard,
                AuditEventId::from_u128(497),
                &mut SyntheticRandom(0x4d),
            ),
            Err(VaultMutationErrorV1::SecondaryPasswordRequired)
        );
        assert!(matches!(
            prepare_delete_entry_v1(
                &protected,
                &master,
                EntryId::from_u128(3),
                1_700_000_000_304,
                EntryModificationCredentialV1::SecondaryPassword(SecretBytes::from_utf8(
                    "wrong transition secondary".to_owned()
                )),
                AuditEventId::from_u128(497),
                &mut SyntheticRandom(0x4d),
            ),
            Err(VaultMutationErrorV1::EntryCryptographic(
                EntryCryptographicError::CryptographicFailure
            ))
        ));
        let correctly_deleted = prepare_delete_entry_v1(
            &protected,
            &master,
            EntryId::from_u128(3),
            1_700_000_000_304,
            EntryModificationCredentialV1::SecondaryPassword(SecretBytes::from_utf8(
                "transition secondary one".to_owned(),
            )),
            AuditEventId::from_u128(497),
            &mut SyntheticRandom(0x4d),
        )
        .unwrap_or_else(|error| panic!("protected deletion failed: {error:?}"));
        let opened_deleted = open_structured_vault_v1(&correctly_deleted, &master)
            .unwrap_or_else(|error| panic!("protected deletion did not open: {error:?}"));
        assert!(opened_deleted.payload().entries().is_empty());

        let same_password_rewrap = prepare_change_entry_protection_v1(
            &protected,
            &master,
            EntryId::from_u128(3),
            EntryProtectionChangeV1::ReconfigureSecondaryPassword {
                current_secondary_password: SecretBytes::from_utf8(
                    "transition secondary one".to_owned(),
                ),
                hint: "public transition hint one".to_owned(),
                kdf_parameters: minimum_parameters(),
                new_secondary_password: None,
            },
            1_700_000_000_304,
            AuditEventId::from_u128(498),
            &mut SyntheticRandom(0x4c),
        )
        .unwrap_or_else(|error| panic!("same-password rewrap failed: {error:?}"));
        let opened_same_password = open_structured_vault_v1(&same_password_rewrap, &master)
            .unwrap_or_else(|error| panic!("same-password candidate did not open: {error:?}"));
        let same_password_entry = &opened_same_password.payload().entries()[0];
        assert_entry_ciphertexts_unchanged(protected_entry, same_password_entry);
        assert!(protected_entry.wrapped_dek() != same_password_entry.wrapped_dek());
        let same_password_dek =
            open_test_protected_dek(&opened_same_password, "transition secondary one")
                .unwrap_or_else(|error| panic!("retained secondary password failed: {error:?}"));
        assert_eq!(
            same_password_dek.expose_secret(),
            original_dek.expose_secret()
        );
        assert_eq!(
            opened_same_password.payload().audit_events()[3].changed_fields(),
            AuditChangedFieldsV1::PROTECTION
        );

        let duplicate_enable = prepare_change_entry_protection_v1(
            &protected,
            &master,
            EntryId::from_u128(3),
            EntryProtectionChangeV1::EnableSecondaryPassword {
                hint: String::new(),
                kdf_parameters: minimum_parameters(),
                secondary_password: SecretBytes::from_utf8("unused synthetic value".to_owned()),
            },
            1_700_000_000_304,
            AuditEventId::from_u128(404),
            &mut SyntheticRandom(0x46),
        );
        assert!(matches!(
            duplicate_enable,
            Err(VaultMutationErrorV1::ProtectionModeMismatch)
        ));
        let wrong_rotation = prepare_change_entry_protection_v1(
            &protected,
            &master,
            EntryId::from_u128(3),
            EntryProtectionChangeV1::ReconfigureSecondaryPassword {
                current_secondary_password: SecretBytes::from_utf8(
                    "wrong transition secondary".to_owned(),
                ),
                hint: "public transition hint two".to_owned(),
                kdf_parameters: minimum_parameters(),
                new_secondary_password: None,
            },
            1_700_000_000_304,
            AuditEventId::from_u128(404),
            &mut SyntheticRandom(0x47),
        );
        assert!(matches!(
            wrong_rotation,
            Err(VaultMutationErrorV1::EntryCryptographic(
                EntryCryptographicError::CryptographicFailure
            ))
        ));

        let rotated_with_hint = prepare_change_entry_protection_v1(
            &protected,
            &master,
            EntryId::from_u128(3),
            EntryProtectionChangeV1::ReconfigureSecondaryPassword {
                current_secondary_password: SecretBytes::from_utf8(
                    "transition secondary one".to_owned(),
                ),
                hint: "public transition hint two".to_owned(),
                kdf_parameters: minimum_parameters(),
                new_secondary_password: Some(SecretBytes::from_utf8(
                    "transition secondary two".to_owned(),
                )),
            },
            1_700_000_000_304,
            AuditEventId::from_u128(404),
            &mut SyntheticRandom(0x48),
        )
        .unwrap_or_else(|error| panic!("secondary rotation failed: {error:?}"));
        let opened_rotated = open_structured_vault_v1(&rotated_with_hint, &master)
            .unwrap_or_else(|error| panic!("rotated vault did not open: {error:?}"));
        let rotated_entry = &opened_rotated.payload().entries()[0];
        assert_entry_ciphertexts_unchanged(protected_entry, rotated_entry);
        assert!(open_test_protected_dek(&opened_rotated, "transition secondary one").is_err());
        let rotated_dek = open_test_protected_dek(&opened_rotated, "transition secondary two")
            .unwrap_or_else(|error| panic!("rotated protected DEK did not open: {error:?}"));
        assert_eq!(rotated_dek.expose_secret(), original_dek.expose_secret());
        assert_eq!(
            opened_rotated.payload().audit_events()[3].changed_fields(),
            AuditChangedFieldsV1::PROTECTION.union(AuditChangedFieldsV1::SECONDARY_HINT)
        );

        let rotated_password_only = prepare_change_entry_protection_v1(
            &rotated_with_hint,
            &master,
            EntryId::from_u128(3),
            EntryProtectionChangeV1::ReconfigureSecondaryPassword {
                current_secondary_password: SecretBytes::from_utf8(
                    "transition secondary two".to_owned(),
                ),
                hint: "public transition hint two".to_owned(),
                kdf_parameters: minimum_parameters(),
                new_secondary_password: Some(SecretBytes::from_utf8(
                    "transition secondary three".to_owned(),
                )),
            },
            1_700_000_000_305,
            AuditEventId::from_u128(405),
            &mut SyntheticRandom(0x49),
        )
        .unwrap_or_else(|error| panic!("password-only rotation failed: {error:?}"));
        let opened_password_only = open_structured_vault_v1(&rotated_password_only, &master)
            .unwrap_or_else(|error| panic!("password-only vault did not open: {error:?}"));
        let password_only_entry = &opened_password_only.payload().entries()[0];
        assert_entry_ciphertexts_unchanged(rotated_entry, password_only_entry);
        assert!(
            open_test_protected_dek(&opened_password_only, "transition secondary two").is_err()
        );
        let password_only_dek =
            open_test_protected_dek(&opened_password_only, "transition secondary three")
                .unwrap_or_else(|error| panic!("second rotated DEK did not open: {error:?}"));
        assert_eq!(
            password_only_dek.expose_secret(),
            original_dek.expose_secret()
        );
        assert_eq!(
            opened_password_only.payload().audit_events()[4].changed_fields(),
            AuditChangedFieldsV1::PROTECTION
        );

        let wrong_disable = prepare_change_entry_protection_v1(
            &rotated_password_only,
            &master,
            EntryId::from_u128(3),
            EntryProtectionChangeV1::DisableSecondaryPassword {
                current_secondary_password: SecretBytes::from_utf8(
                    "transition secondary two".to_owned(),
                ),
            },
            1_700_000_000_306,
            AuditEventId::from_u128(406),
            &mut SyntheticRandom(0x4a),
        );
        assert!(matches!(
            wrong_disable,
            Err(VaultMutationErrorV1::EntryCryptographic(
                EntryCryptographicError::CryptographicFailure
            ))
        ));
        let standard_again = prepare_change_entry_protection_v1(
            &rotated_password_only,
            &master,
            EntryId::from_u128(3),
            EntryProtectionChangeV1::DisableSecondaryPassword {
                current_secondary_password: SecretBytes::from_utf8(
                    "transition secondary three".to_owned(),
                ),
            },
            1_700_000_000_306,
            AuditEventId::from_u128(406),
            &mut SyntheticRandom(0x4b),
        )
        .unwrap_or_else(|error| panic!("disable secondary protection failed: {error:?}"));
        let opened_standard = open_structured_vault_v1(&standard_again, &master)
            .unwrap_or_else(|error| panic!("standard-again vault did not open: {error:?}"));
        let standard_entry = &opened_standard.payload().entries()[0];
        assert!(matches!(
            standard_entry.protection(),
            EntryProtectionDescriptorV1::Standard
        ));
        assert_entry_ciphertexts_unchanged(password_only_entry, standard_entry);
        let standard_dek = open_standard_entry_dek_v1(
            opened_standard.opened_vault().root_key(),
            opened_standard.opened_vault().vault_id(),
            standard_entry.entry_id(),
            standard_entry.wrapped_dek(),
        )
        .unwrap_or_else(|error| panic!("restored standard DEK did not open: {error:?}"));
        assert_eq!(standard_dek.expose_secret(), original_dek.expose_secret());
        let current = open_current_entry_secret_v1(
            &standard_dek,
            opened_standard.opened_vault().vault_id(),
            standard_entry.entry_id(),
            standard_entry.secret_blob(),
        )
        .unwrap_or_else(|error| panic!("unchanged current secret did not open: {error:?}"));
        assert_eq!(
            current.password().expose_secret(),
            b"transition password two"
        );
        let history = open_history_entry_secret_v1(
            &standard_dek,
            opened_standard.opened_vault().vault_id(),
            standard_entry.entry_id(),
            &standard_entry.history_snapshots()[0],
        )
        .unwrap_or_else(|error| panic!("unchanged history did not open: {error:?}"));
        assert_eq!(
            history.password().expose_secret(),
            b"transition password one"
        );
        assert_eq!(
            opened_standard.payload().audit_events()[5].changed_fields(),
            AuditChangedFieldsV1::PROTECTION.union(AuditChangedFieldsV1::SECONDARY_HINT)
        );
        assert_eq!(opened_standard.opened_vault().revision(), 7);
    }

    #[test]
    fn protected_modification_requires_secondary_password_and_enforces_history_limit() {
        let master = SecretBytes::from_utf8("public synthetic master".to_owned());
        let settings = VaultSettingsV1::new(
            ThemeModeV1::System,
            [0x46, 0x88, 0xbb],
            300,
            20,
            true,
            true,
            PasswordHistoryPolicyV1::enabled(1, 0)
                .unwrap_or_else(|error| panic!("history policy rejected: {error:?}")),
        )
        .unwrap_or_else(|error| panic!("settings rejected: {error:?}"));
        let initial = initial_vault(&master, settings, 0x61);
        let created = prepare_create_entry_v1(
            &initial,
            &master,
            EntryId::from_u128(2),
            1_700_000_000_101,
            metadata("protected synthetic entry"),
            secret("protected synthetic one"),
            NewEntryProtectionV1::SecondaryPassword {
                hint: "public synthetic hint".to_owned(),
                kdf_parameters: minimum_parameters(),
                secondary_password: SecretBytes::from_utf8("synthetic secondary".to_owned()),
            },
            AuditEventId::from_u128(101),
            &mut SyntheticRandom(0x71),
        )
        .unwrap_or_else(|error| panic!("protected create failed: {error:?}"));

        let first_change = prepare_modify_entry_v1(
            &created,
            &master,
            EntryId::from_u128(2),
            1_700_000_000_102,
            metadata("protected synthetic entry"),
            Some(PasswordReplacementV1::new(
                secret("protected synthetic two"),
                Some(HistoryId::from_u128(201)),
                HistoryReasonV1::ManualChange,
                None,
            )),
            EntryModificationCredentialV1::SecondaryPassword(SecretBytes::from_utf8(
                "synthetic secondary".to_owned(),
            )),
            AuditEventId::from_u128(102),
            &mut SyntheticRandom(0x81),
        )
        .unwrap_or_else(|error| panic!("first protected modify failed: {error:?}"));
        let second_change = prepare_modify_entry_v1(
            &first_change,
            &master,
            EntryId::from_u128(2),
            1_700_000_000_103,
            metadata("protected synthetic entry"),
            Some(PasswordReplacementV1::new(
                secret("protected synthetic three"),
                Some(HistoryId::from_u128(202)),
                HistoryReasonV1::GeneratedReplacement,
                Some(AuditEventId::from_u128(104)),
            )),
            EntryModificationCredentialV1::SecondaryPassword(SecretBytes::from_utf8(
                "synthetic secondary".to_owned(),
            )),
            AuditEventId::from_u128(103),
            &mut SyntheticRandom(0x91),
        )
        .unwrap_or_else(|error| panic!("second protected modify failed: {error:?}"));

        let opened = open_structured_vault_v1(&second_change, &master)
            .unwrap_or_else(|error| panic!("protected candidate did not open: {error:?}"));
        let entry = &opened.payload().entries()[0];
        let EntryProtectionDescriptorV1::SecondaryPassword(descriptor) = entry.protection() else {
            panic!("protected entry lost its descriptor")
        };
        let secondary_key = derive_secondary_password_key(
            &SecretBytes::from_utf8("synthetic secondary".to_owned()),
            descriptor.kdf_salt(),
            descriptor.kdf_parameters(),
        )
        .unwrap_or_else(|error| panic!("secondary key derivation failed: {error:?}"));
        let dek = open_protected_entry_dek_v1(
            opened.opened_vault().root_key(),
            &secondary_key,
            opened.opened_vault().vault_id(),
            entry.entry_id(),
            entry.wrapped_dek(),
        )
        .unwrap_or_else(|error| panic!("protected DEK open failed: {error:?}"));
        let current = open_current_entry_secret_v1(
            &dek,
            opened.opened_vault().vault_id(),
            entry.entry_id(),
            entry.secret_blob(),
        )
        .unwrap_or_else(|error| panic!("current protected secret open failed: {error:?}"));
        assert_eq!(
            current.password().expose_secret(),
            b"protected synthetic three"
        );
        assert_eq!(entry.history_snapshots().len(), 1);
        let history = open_history_entry_secret_v1(
            &dek,
            opened.opened_vault().vault_id(),
            entry.entry_id(),
            &entry.history_snapshots()[0],
        )
        .unwrap_or_else(|error| panic!("retained history did not open: {error:?}"));
        assert_eq!(
            history.password().expose_secret(),
            b"protected synthetic two"
        );
        assert_eq!(opened.payload().audit_events().len(), 4);
        assert_eq!(
            opened.payload().audit_events()[3].event_type(),
            AuditEventTypeV1::HistoryPruned
        );

        let wrong_secondary = prepare_modify_entry_v1(
            &second_change,
            &master,
            EntryId::from_u128(2),
            1_700_000_000_104,
            metadata("unauthorized rename"),
            None,
            EntryModificationCredentialV1::SecondaryPassword(SecretBytes::from_utf8(
                "wrong synthetic secondary".to_owned(),
            )),
            AuditEventId::from_u128(105),
            &mut SyntheticRandom(0xa1),
        );
        assert!(matches!(
            wrong_secondary,
            Err(VaultMutationErrorV1::EntryCryptographic(
                EntryCryptographicError::CryptographicFailure
            ))
        ));

        let restored = prepare_restore_entry_history_v1(
            &second_change,
            &master,
            EntryId::from_u128(2),
            HistoryId::from_u128(202),
            Some(HistoryId::from_u128(203)),
            EntryModificationCredentialV1::SecondaryPassword(SecretBytes::from_utf8(
                "synthetic secondary".to_owned(),
            )),
            1_700_000_000_105,
            AuditEventId::from_u128(106),
            None,
            &mut SyntheticRandom(0xb1),
        )
        .unwrap_or_else(|error| panic!("history restore candidate failed: {error:?}"));
        let opened_restored = open_structured_vault_v1(&restored, &master)
            .unwrap_or_else(|error| panic!("history restore candidate did not open: {error:?}"));
        let restored_entry = &opened_restored.payload().entries()[0];
        let EntryProtectionDescriptorV1::SecondaryPassword(restored_descriptor) =
            restored_entry.protection()
        else {
            panic!("restored protected entry lost its descriptor")
        };
        let restored_secondary_key = derive_secondary_password_key(
            &SecretBytes::from_utf8("synthetic secondary".to_owned()),
            restored_descriptor.kdf_salt(),
            restored_descriptor.kdf_parameters(),
        )
        .unwrap_or_else(|error| panic!("restored secondary derivation failed: {error:?}"));
        let restored_dek = open_protected_entry_dek_v1(
            opened_restored.opened_vault().root_key(),
            &restored_secondary_key,
            opened_restored.opened_vault().vault_id(),
            restored_entry.entry_id(),
            restored_entry.wrapped_dek(),
        )
        .unwrap_or_else(|error| panic!("restored DEK did not open: {error:?}"));
        let restored_current = open_current_entry_secret_v1(
            &restored_dek,
            opened_restored.opened_vault().vault_id(),
            restored_entry.entry_id(),
            restored_entry.secret_blob(),
        )
        .unwrap_or_else(|error| panic!("restored current did not open: {error:?}"));
        assert_eq!(
            restored_current.password().expose_secret(),
            b"protected synthetic two"
        );
        assert_eq!(restored_entry.history_snapshots().len(), 1);
        let replaced_current_history = open_history_entry_secret_v1(
            &restored_dek,
            opened_restored.opened_vault().vault_id(),
            restored_entry.entry_id(),
            &restored_entry.history_snapshots()[0],
        )
        .unwrap_or_else(|error| panic!("replaced current history did not open: {error:?}"));
        assert_eq!(
            replaced_current_history.password().expose_secret(),
            b"protected synthetic three"
        );
        assert_eq!(
            restored_entry.history_snapshots()[0].reason(),
            HistoryReasonV1::HistoryRestore
        );

        let pruned = prepare_prune_entry_history_v1(
            &restored,
            &master,
            EntryId::from_u128(2),
            HistoryPruneSelectionV1::All,
            EntryModificationCredentialV1::SecondaryPassword(SecretBytes::from_utf8(
                "synthetic secondary".to_owned(),
            )),
            1_700_000_000_106,
            AuditEventId::from_u128(107),
            &mut SyntheticRandom(0xc1),
        )
        .unwrap_or_else(|error| panic!("history prune candidate failed: {error:?}"));
        let opened_pruned = open_structured_vault_v1(&pruned, &master)
            .unwrap_or_else(|error| panic!("history prune candidate did not open: {error:?}"));
        assert!(
            opened_pruned.payload().entries()[0]
                .history_snapshots()
                .is_empty()
        );
        assert_eq!(opened_pruned.payload().audit_events().len(), 6);
        assert_eq!(
            opened_pruned.payload().audit_events()[5].event_type(),
            AuditEventTypeV1::HistoryPruned
        );
    }

    #[test]
    fn settings_change_is_value_free_and_does_not_silently_prune_history() {
        let master = SecretBytes::from_utf8("public synthetic master".to_owned());
        let initial = initial_vault(&master, VaultSettingsV1::default(), 0xb1);
        let new_settings = VaultSettingsV1::new(
            ThemeModeV1::Dark,
            [1, 2, 3],
            600,
            30,
            false,
            false,
            PasswordHistoryPolicyV1::enabled(5, 90)
                .unwrap_or_else(|error| panic!("history policy rejected: {error:?}")),
        )
        .unwrap_or_else(|error| panic!("settings rejected: {error:?}"));
        let candidate = prepare_change_settings_v1(
            &initial,
            &master,
            new_settings,
            1_700_000_000_201,
            AuditEventId::from_u128(301),
            &mut SyntheticRandom(0xc1),
        )
        .unwrap_or_else(|error| panic!("settings candidate failed: {error:?}"));
        let opened = open_structured_vault_v1(&candidate, &master)
            .unwrap_or_else(|error| panic!("settings candidate did not open: {error:?}"));
        assert_eq!(opened.opened_vault().revision(), 2);
        assert_eq!(opened.payload().settings(), new_settings);
        assert_eq!(opened.payload().audit_events().len(), 1);
        assert_eq!(
            opened.payload().audit_events()[0].event_type(),
            AuditEventTypeV1::SettingsChanged
        );
        assert_eq!(
            opened.payload().audit_events()[0].changed_fields(),
            new_settings.changed_fields_from(VaultSettingsV1::default())
        );
        assert_eq!(opened.payload().audit_events()[0].entry_id(), None);
        assert_eq!(
            prepare_change_settings_v1(
                &candidate,
                &master,
                new_settings,
                1_700_000_000_202,
                AuditEventId::from_u128(302),
                &mut SyntheticRandom(0xd1),
            ),
            Err(VaultMutationErrorV1::NoChanges)
        );
    }

    #[test]
    fn recovery_contents_become_a_new_revision_without_rolling_back_current_audit() {
        let master = SecretBytes::from_utf8("public synthetic master".to_owned());
        let initial = initial_vault(&master, VaultSettingsV1::default(), 0xd1);
        let recovery = prepare_create_entry_v1(
            &initial,
            &master,
            EntryId::from_u128(9),
            1_700_000_000_301,
            metadata("recoverable synthetic entry"),
            secret("recoverable synthetic password"),
            NewEntryProtectionV1::Standard,
            AuditEventId::from_u128(401),
            &mut SyntheticRandom(0xe1),
        )
        .unwrap_or_else(|error| panic!("recovery fixture creation failed: {error:?}"));
        let current = prepare_delete_entry_v1(
            &recovery,
            &master,
            EntryId::from_u128(9),
            1_700_000_000_302,
            EntryModificationCredentialV1::Standard,
            AuditEventId::from_u128(402),
            &mut SyntheticRandom(0xf1),
        )
        .unwrap_or_else(|error| panic!("current fixture creation failed: {error:?}"));
        let restored = prepare_restore_vault_from_recovery_v1(
            &current,
            &master,
            &recovery,
            &master,
            1_700_000_000_303,
            AuditEventId::from_u128(403),
            &mut SyntheticRandom(0x31),
        )
        .unwrap_or_else(|error| panic!("recovery restore candidate failed: {error:?}"));
        let opened = open_structured_vault_v1(&restored, &master)
            .unwrap_or_else(|error| panic!("recovery restore candidate did not open: {error:?}"));

        assert_eq!(opened.opened_vault().revision(), 4);
        assert_eq!(opened.payload().entries().len(), 1);
        assert_eq!(
            opened.payload().entries()[0].name(),
            "recoverable synthetic entry"
        );
        assert_eq!(opened.payload().audit_events().len(), 3);
        assert_eq!(
            opened.payload().audit_events()[0].event_type(),
            AuditEventTypeV1::EntryCreated
        );
        assert_eq!(
            opened.payload().audit_events()[1].event_type(),
            AuditEventTypeV1::EntryDeleted
        );
        assert_eq!(
            opened.payload().audit_events()[2].event_type(),
            AuditEventTypeV1::RecoveryRestored
        );
        assert_eq!(
            opened.payload().audit_events()[2].changed_fields(),
            AuditChangedFieldsV1::VAULT_CONTENTS
        );

        let unrelated = initial_vault(&master, VaultSettingsV1::default(), 0x41);
        assert!(matches!(
            prepare_restore_vault_from_recovery_v1(
                &current,
                &master,
                &unrelated,
                &master,
                1_700_000_000_304,
                AuditEventId::from_u128(404),
                &mut SyntheticRandom(0x51),
            ),
            Err(VaultMutationErrorV1::RecoveryVaultIdentityMismatch)
        ));
    }
}
