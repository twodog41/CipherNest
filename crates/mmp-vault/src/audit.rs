use core::fmt;

use mmp_crypto::{CryptoError, SecretKey, compute_audit_event_mac, verify_audit_event_mac};
use mmp_domain::{AuditEventId, EntryId};

/// Maximum audit events accepted by payload v1.
pub const MAX_AUDIT_EVENT_COUNT: usize = 100_000;
/// Maximum UTF-8 byte length of an audit entry-name snapshot.
pub const MAX_AUDIT_NAME_LENGTH: usize = 1_024;

/// Password-free audit event types.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum AuditEventTypeV1 {
    /// A new entry was created.
    EntryCreated = 1,
    /// One or more whitelisted fields changed.
    EntryModified = 2,
    /// An entry and its wrapped key material were deleted.
    EntryDeleted = 3,
    /// Encrypted password-history snapshots were pruned.
    HistoryPruned = 4,
    /// The vault root key was rewrapped under a new master password.
    MasterPasswordChanged = 5,
    /// Non-secret application settings changed.
    SettingsChanged = 6,
    /// Authenticated contents from a recovery version were restored as a new revision.
    RecoveryRestored = 7,
}

impl AuditEventTypeV1 {
    pub(crate) fn from_byte(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::EntryCreated),
            2 => Some(Self::EntryModified),
            3 => Some(Self::EntryDeleted),
            4 => Some(Self::HistoryPruned),
            5 => Some(Self::MasterPasswordChanged),
            6 => Some(Self::SettingsChanged),
            7 => Some(Self::RecoveryRestored),
            _ => None,
        }
    }

    const fn requires_entry(self) -> bool {
        matches!(
            self,
            Self::EntryCreated | Self::EntryModified | Self::EntryDeleted | Self::HistoryPruned
        )
    }
}

/// Closed bit set of field names that may appear in an audit event.
///
/// The type deliberately has no field capable of containing a previous or current password value.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AuditChangedFieldsV1(u16);

impl AuditChangedFieldsV1 {
    const NAME_BIT: u16 = 1 << 0;
    const USERNAME_BIT: u16 = 1 << 1;
    const URL_TEXT_BIT: u16 = 1 << 2;
    const NOTES_BIT: u16 = 1 << 3;
    const TAGS_BIT: u16 = 1 << 4;
    const PROTECTION_BIT: u16 = 1 << 5;
    const SECONDARY_HINT_BIT: u16 = 1 << 6;
    const PASSWORD_BIT: u16 = 1 << 7;
    const HISTORY_BIT: u16 = 1 << 8;
    const HISTORY_POLICY_BIT: u16 = 1 << 9;
    const THEME_BIT: u16 = 1 << 10;
    const MASTER_PASSWORD_BIT: u16 = 1 << 11;
    const AUTO_LOCK_BIT: u16 = 1 << 12;
    const CLIPBOARD_TIMEOUT_BIT: u16 = 1 << 13;
    const FLOATING_BALL_BIT: u16 = 1 << 14;
    const VAULT_CONTENTS_BIT: u16 = 1 << 15;
    const ENTRY_CREATE_BITS: u16 = Self::NAME_BIT
        | Self::USERNAME_BIT
        | Self::URL_TEXT_BIT
        | Self::NOTES_BIT
        | Self::TAGS_BIT
        | Self::PROTECTION_BIT
        | Self::SECONDARY_HINT_BIT
        | Self::PASSWORD_BIT;
    const ENTRY_MODIFY_BITS: u16 = Self::ENTRY_CREATE_BITS | Self::HISTORY_BIT;
    const SETTINGS_BITS: u16 = Self::HISTORY_POLICY_BIT
        | Self::THEME_BIT
        | Self::AUTO_LOCK_BIT
        | Self::CLIPBOARD_TIMEOUT_BIT
        | Self::FLOATING_BALL_BIT;

    /// No changed fields.
    pub const NONE: Self = Self(0);
    /// Entry name changed.
    pub const NAME: Self = Self(Self::NAME_BIT);
    /// Username changed.
    pub const USERNAME: Self = Self(Self::USERNAME_BIT);
    /// URL-like text changed.
    pub const URL_TEXT: Self = Self(Self::URL_TEXT_BIT);
    /// Notes changed.
    pub const NOTES: Self = Self(Self::NOTES_BIT);
    /// Tag set changed.
    pub const TAGS: Self = Self(Self::TAGS_BIT);
    /// Entry protection mode or secondary-credential wrapping configuration changed.
    pub const PROTECTION: Self = Self(Self::PROTECTION_BIT);
    /// Secondary-password hint changed, never the secondary password value.
    pub const SECONDARY_HINT: Self = Self(Self::SECONDARY_HINT_BIT);
    /// Current password changed; this flag carries no old or new password value.
    pub const PASSWORD: Self = Self(Self::PASSWORD_BIT);
    /// Encrypted history snapshots changed.
    pub const HISTORY: Self = Self(Self::HISTORY_BIT);
    /// History retention policy changed.
    pub const HISTORY_POLICY: Self = Self(Self::HISTORY_POLICY_BIT);
    /// Appearance settings changed (theme, accent color, or motion effects).
    pub const THEME: Self = Self(Self::THEME_BIT);
    /// Master password changed; this flag carries no password value.
    pub const MASTER_PASSWORD: Self = Self(Self::MASTER_PASSWORD_BIT);
    /// Automatic-lock timeout changed; this flag carries no timeout value.
    pub const AUTO_LOCK: Self = Self(Self::AUTO_LOCK_BIT);
    /// Clipboard-clear timeout changed; this flag carries no timeout value.
    pub const CLIPBOARD_TIMEOUT: Self = Self(Self::CLIPBOARD_TIMEOUT_BIT);
    /// Floating-ball visibility changed; this flag carries no setting value.
    pub const FLOATING_BALL: Self = Self(Self::FLOATING_BALL_BIT);
    /// Recovery replaced the vault's settings and entry set; this carries no recovered value.
    pub const VAULT_CONTENTS: Self = Self(Self::VAULT_CONTENTS_BIT);

    /// Returns the union of two field sets.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns whether no field name is selected.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns whether every field in `other` is present.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    pub(crate) const fn bits(self) -> u16 {
        self.0
    }

    pub(crate) const fn from_bits(bits: u16) -> Option<Self> {
        // V1 deliberately assigns every bit in this u16. Event-specific
        // validation below still rejects fields that do not belong to the
        // decoded event type.
        Some(Self(bits))
    }
}

/// Structural or authentication failure for an audit event chain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditLogError {
    /// An event uses a zero ID, zero sequence, zero timestamp, or inconsistent entry fields.
    InvalidEvent,
    /// An event-name snapshot is empty, invalid UTF-8, or too long.
    InvalidName,
    /// Changed-field names do not match the event type's closed allow-list.
    InvalidChangedFields,
    /// Sequence numbers are not consecutive from one.
    BrokenSequence,
    /// An event's previous-MAC field does not match the preceding event.
    BrokenChain,
    /// HMAC computation or verification failed.
    AuthenticationFailed,
    /// The next sequence would overflow.
    SequenceOverflow,
}

/// One canonical, password-free, HMAC-authenticated audit event.
pub struct AuditEventV1 {
    event_id: AuditEventId,
    sequence: u64,
    timestamp_unix_millis: u64,
    event_type: AuditEventTypeV1,
    entry_id: Option<EntryId>,
    entry_name_snapshot: Option<String>,
    changed_fields: AuditChangedFieldsV1,
    previous_event_mac: [u8; 32],
    event_mac: [u8; 32],
}

impl AuditEventV1 {
    /// Opaque event identity.
    #[must_use]
    pub const fn event_id(&self) -> AuditEventId {
        self.event_id
    }

    /// Strictly increasing sequence number starting at one.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Event time as Unix epoch milliseconds.
    #[must_use]
    pub const fn timestamp_unix_millis(&self) -> u64 {
        self.timestamp_unix_millis
    }

    /// Closed event type.
    #[must_use]
    pub const fn event_type(&self) -> AuditEventTypeV1 {
        self.event_type
    }

    /// Owning entry for entry-scoped event types.
    #[must_use]
    pub const fn entry_id(&self) -> Option<EntryId> {
        self.entry_id
    }

    /// Entry name at event time, available only after unlocking the outer vault.
    #[must_use]
    pub fn entry_name_snapshot(&self) -> Option<&str> {
        self.entry_name_snapshot.as_deref()
    }

    /// Whitelisted names of changed fields, never their values.
    #[must_use]
    pub const fn changed_fields(&self) -> AuditChangedFieldsV1 {
        self.changed_fields
    }

    /// MAC of the preceding event, or all zeroes for the first event.
    #[must_use]
    pub const fn previous_event_mac(&self) -> &[u8; 32] {
        &self.previous_event_mac
    }

    /// HMAC-SHA-256 of this event's canonical body.
    #[must_use]
    pub const fn event_mac(&self) -> &[u8; 32] {
        &self.event_mac
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_encoded_parts(
        event_id: AuditEventId,
        sequence: u64,
        timestamp_unix_millis: u64,
        event_type: AuditEventTypeV1,
        entry_id: Option<EntryId>,
        entry_name_snapshot: Option<String>,
        changed_fields: AuditChangedFieldsV1,
        previous_event_mac: [u8; 32],
        event_mac: [u8; 32],
    ) -> Result<Self, AuditLogError> {
        validate_event_fields(
            event_id,
            sequence,
            timestamp_unix_millis,
            event_type,
            entry_id,
            entry_name_snapshot.as_deref(),
            changed_fields,
        )?;
        Ok(Self {
            event_id,
            sequence,
            timestamp_unix_millis,
            event_type,
            entry_id,
            entry_name_snapshot,
            changed_fields,
            previous_event_mac,
            event_mac,
        })
    }

    fn canonical_body(&self) -> Result<Vec<u8>, AuditLogError> {
        canonical_audit_body(
            self.event_id,
            self.sequence,
            self.timestamp_unix_millis,
            self.event_type,
            self.entry_id,
            self.entry_name_snapshot.as_deref(),
            self.changed_fields,
            &self.previous_event_mac,
        )
    }
}

impl fmt::Debug for AuditEventV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuditEventV1")
            .field("event_id", &"[REDACTED]")
            .field("sequence", &self.sequence)
            .field("timestamp_unix_millis", &self.timestamp_unix_millis)
            .field("event_type", &self.event_type)
            .field("entry", &self.entry_id.map(|_| "[REDACTED]"))
            .field(
                "entry_name_snapshot",
                &self.entry_name_snapshot.as_ref().map(|_| "[REDACTED]"),
            )
            .field("changed_fields", &self.changed_fields)
            .field("previous_event_mac", &"[REDACTED]")
            .field("event_mac", &"[REDACTED]")
            .finish()
    }
}

/// Creates the next authenticated event, deriving sequence and previous MAC from `previous`.
#[allow(clippy::too_many_arguments)]
pub fn create_next_audit_event_v1(
    audit_key: &SecretKey,
    previous: Option<&AuditEventV1>,
    event_id: AuditEventId,
    timestamp_unix_millis: u64,
    event_type: AuditEventTypeV1,
    entry_id: Option<EntryId>,
    entry_name_snapshot: Option<String>,
    changed_fields: AuditChangedFieldsV1,
) -> Result<AuditEventV1, AuditLogError> {
    let (sequence, previous_event_mac) = match previous {
        Some(previous) => (
            previous
                .sequence
                .checked_add(1)
                .ok_or(AuditLogError::SequenceOverflow)?,
            previous.event_mac,
        ),
        None => (1, [0; 32]),
    };
    validate_event_fields(
        event_id,
        sequence,
        timestamp_unix_millis,
        event_type,
        entry_id,
        entry_name_snapshot.as_deref(),
        changed_fields,
    )?;
    let body = canonical_audit_body(
        event_id,
        sequence,
        timestamp_unix_millis,
        event_type,
        entry_id,
        entry_name_snapshot.as_deref(),
        changed_fields,
        &previous_event_mac,
    )?;
    let event_mac = compute_audit_event_mac(audit_key, &body).map_err(map_crypto_error)?;
    AuditEventV1::from_encoded_parts(
        event_id,
        sequence,
        timestamp_unix_millis,
        event_type,
        entry_id,
        entry_name_snapshot,
        changed_fields,
        previous_event_mac,
        event_mac,
    )
}

/// Verifies sequence, linkage, and every event HMAC from the beginning of the chain.
pub fn verify_audit_chain_v1(
    audit_key: &SecretKey,
    events: &[AuditEventV1],
) -> Result<(), AuditLogError> {
    let mut expected_sequence = 1_u64;
    let mut expected_previous_mac = [0_u8; 32];
    for event in events {
        if event.sequence != expected_sequence {
            return Err(AuditLogError::BrokenSequence);
        }
        if event.previous_event_mac != expected_previous_mac {
            return Err(AuditLogError::BrokenChain);
        }
        let body = event.canonical_body()?;
        verify_audit_event_mac(audit_key, &body, &event.event_mac).map_err(map_crypto_error)?;
        expected_sequence = expected_sequence
            .checked_add(1)
            .ok_or(AuditLogError::SequenceOverflow)?;
        expected_previous_mac = event.event_mac;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_event_fields(
    event_id: AuditEventId,
    sequence: u64,
    timestamp_unix_millis: u64,
    event_type: AuditEventTypeV1,
    entry_id: Option<EntryId>,
    entry_name_snapshot: Option<&str>,
    changed_fields: AuditChangedFieldsV1,
) -> Result<(), AuditLogError> {
    if event_id.is_zero() || sequence == 0 || timestamp_unix_millis == 0 {
        return Err(AuditLogError::InvalidEvent);
    }
    if entry_id.is_some_and(EntryId::is_zero) {
        return Err(AuditLogError::InvalidEvent);
    }
    if event_type.requires_entry() != entry_id.is_some()
        || event_type.requires_entry() != entry_name_snapshot.is_some()
    {
        return Err(AuditLogError::InvalidEvent);
    }
    if let Some(name) = entry_name_snapshot
        && (name.is_empty() || name.len() > MAX_AUDIT_NAME_LENGTH)
    {
        return Err(AuditLogError::InvalidName);
    }
    let valid_changed_fields = match event_type {
        AuditEventTypeV1::EntryCreated => {
            !changed_fields.is_empty()
                && changed_fields.bits() & !AuditChangedFieldsV1::ENTRY_CREATE_BITS == 0
        }
        AuditEventTypeV1::EntryModified => {
            !changed_fields.is_empty()
                && changed_fields.bits() & !AuditChangedFieldsV1::ENTRY_MODIFY_BITS == 0
        }
        AuditEventTypeV1::EntryDeleted => changed_fields.is_empty(),
        AuditEventTypeV1::HistoryPruned => changed_fields == AuditChangedFieldsV1::HISTORY,
        AuditEventTypeV1::MasterPasswordChanged => {
            changed_fields == AuditChangedFieldsV1::MASTER_PASSWORD
        }
        AuditEventTypeV1::SettingsChanged => {
            !changed_fields.is_empty()
                && changed_fields.bits() & !AuditChangedFieldsV1::SETTINGS_BITS == 0
        }
        AuditEventTypeV1::RecoveryRestored => {
            changed_fields == AuditChangedFieldsV1::VAULT_CONTENTS
        }
    };
    if !valid_changed_fields {
        return Err(AuditLogError::InvalidChangedFields);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn canonical_audit_body(
    event_id: AuditEventId,
    sequence: u64,
    timestamp_unix_millis: u64,
    event_type: AuditEventTypeV1,
    entry_id: Option<EntryId>,
    entry_name_snapshot: Option<&str>,
    changed_fields: AuditChangedFieldsV1,
    previous_event_mac: &[u8; 32],
) -> Result<Vec<u8>, AuditLogError> {
    let name_length = entry_name_snapshot
        .map(|name| u32::try_from(name.len()).map_err(|_| AuditLogError::InvalidName))
        .transpose()?;
    let mut encoded = Vec::with_capacity(128 + entry_name_snapshot.map(str::len).unwrap_or(0));
    encoded.extend_from_slice(&event_id.into_bytes());
    encoded.extend_from_slice(&sequence.to_be_bytes());
    encoded.extend_from_slice(&timestamp_unix_millis.to_be_bytes());
    encoded.push(event_type as u8);
    match entry_id {
        Some(entry_id) => {
            encoded.push(1);
            encoded.extend_from_slice(&entry_id.into_bytes());
        }
        None => encoded.push(0),
    }
    match (entry_name_snapshot, name_length) {
        (Some(name), Some(length)) => {
            encoded.push(1);
            encoded.extend_from_slice(&length.to_be_bytes());
            encoded.extend_from_slice(name.as_bytes());
        }
        (None, None) => encoded.push(0),
        _ => return Err(AuditLogError::InvalidName),
    }
    encoded.extend_from_slice(&changed_fields.bits().to_be_bytes());
    encoded.extend_from_slice(previous_event_mac);
    Ok(encoded)
}

fn map_crypto_error(_error: CryptoError) -> AuditLogError {
    AuditLogError::AuthenticationFailed
}

#[cfg(test)]
mod tests {
    use mmp_crypto::SecretKey;
    use mmp_domain::{AuditEventId, EntryId};

    use super::{
        AuditChangedFieldsV1, AuditEventTypeV1, AuditLogError, create_next_audit_event_v1,
        verify_audit_chain_v1,
    };

    fn fixture_chain(key: &SecretKey) -> Vec<super::AuditEventV1> {
        let created = create_next_audit_event_v1(
            key,
            None,
            AuditEventId::from_u128(1),
            1_700_000_000_001,
            AuditEventTypeV1::EntryCreated,
            Some(EntryId::from_u128(7)),
            Some("synthetic entry".to_owned()),
            AuditChangedFieldsV1::NAME.union(AuditChangedFieldsV1::PASSWORD),
        )
        .unwrap_or_else(|error| panic!("create audit event failed: {error:?}"));
        let modified = create_next_audit_event_v1(
            key,
            Some(&created),
            AuditEventId::from_u128(2),
            1_700_000_000_002,
            AuditEventTypeV1::EntryModified,
            Some(EntryId::from_u128(7)),
            Some("synthetic entry".to_owned()),
            AuditChangedFieldsV1::PASSWORD,
        )
        .unwrap_or_else(|error| panic!("modify audit event failed: {error:?}"));
        vec![created, modified]
    }

    #[test]
    fn password_free_chain_authenticates_sequence_linkage_and_body() {
        let key = SecretKey::from_bytes([0x61; 32]);
        let mut events = fixture_chain(&key);

        assert_eq!(verify_audit_chain_v1(&key, &events), Ok(()));
        assert_eq!(events[0].sequence(), 1);
        assert_eq!(events[1].sequence(), 2);
        assert_eq!(events[1].previous_event_mac(), events[0].event_mac());
        let debug = format!("{:?}", events[1]);
        assert!(!debug.contains("synthetic entry"));

        events[1].changed_fields = AuditChangedFieldsV1::NOTES;
        assert_eq!(
            verify_audit_chain_v1(&key, &events),
            Err(AuditLogError::AuthenticationFailed)
        );
    }

    #[test]
    fn chain_rejects_wrong_key_and_broken_link() {
        let key = SecretKey::from_bytes([0x61; 32]);
        let wrong_key = SecretKey::from_bytes([0x62; 32]);
        let mut events = fixture_chain(&key);

        assert_eq!(
            verify_audit_chain_v1(&wrong_key, &events),
            Err(AuditLogError::AuthenticationFailed)
        );
        events[1].previous_event_mac[0] ^= 1;
        assert_eq!(
            verify_audit_chain_v1(&key, &events),
            Err(AuditLogError::BrokenChain)
        );
    }

    #[test]
    fn global_and_entry_event_shapes_cannot_be_confused() {
        let key = SecretKey::from_bytes([0x61; 32]);
        assert!(matches!(
            create_next_audit_event_v1(
                &key,
                None,
                AuditEventId::from_u128(1),
                1,
                AuditEventTypeV1::MasterPasswordChanged,
                Some(EntryId::from_u128(7)),
                Some("synthetic entry".to_owned()),
                AuditChangedFieldsV1::MASTER_PASSWORD,
            ),
            Err(AuditLogError::InvalidEvent)
        ));
        assert!(matches!(
            create_next_audit_event_v1(
                &key,
                None,
                AuditEventId::from_u128(1),
                1,
                AuditEventTypeV1::EntryDeleted,
                None,
                None,
                AuditChangedFieldsV1::NONE,
            ),
            Err(AuditLogError::InvalidEvent)
        ));
        assert!(matches!(
            create_next_audit_event_v1(
                &key,
                None,
                AuditEventId::from_u128(2),
                2,
                AuditEventTypeV1::SettingsChanged,
                None,
                None,
                AuditChangedFieldsV1::PASSWORD,
            ),
            Err(AuditLogError::InvalidChangedFields)
        ));
        assert!(matches!(
            create_next_audit_event_v1(
                &key,
                None,
                AuditEventId::from_u128(3),
                3,
                AuditEventTypeV1::HistoryPruned,
                Some(EntryId::from_u128(7)),
                Some("synthetic entry".to_owned()),
                AuditChangedFieldsV1::NONE,
            ),
            Err(AuditLogError::InvalidChangedFields)
        ));
    }
}
