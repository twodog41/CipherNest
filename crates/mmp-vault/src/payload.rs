use core::fmt;
use std::collections::HashSet;

use mmp_crypto::{
    ARGON2_SALT_LENGTH, AeadBlob, KdfParameterError, KdfParameters, XCHACHA20_NONCE_LENGTH,
    XCHACHA20_TAG_LENGTH,
};
use mmp_domain::{EntryId, HistoryId};

use crate::{
    AuditChangedFieldsV1, AuditEventTypeV1, AuditEventV1, AuditLogError, EncryptedHistoryV1,
    HistoryFormatError, HistoryReasonV1, MAX_AUDIT_EVENT_COUNT, MAX_AUDIT_NAME_LENGTH,
    MAX_ENCRYPTED_PAYLOAD_LENGTH, MAX_HISTORY_CIPHERTEXT_LENGTH, MAX_HISTORY_COUNT,
    PasswordHistoryPolicyV1, SettingsFormatError, ThemeModeV1, VaultSettingsV1,
};

/// Signature of the first canonical decrypted payload encoding.
pub const PAYLOAD_MAGIC: [u8; 8] = *b"MMPPAYL1";
/// Schema version encoded after [`PAYLOAD_MAGIC`].
pub const PAYLOAD_SCHEMA_VERSION: u16 = 1;
/// Maximum number of entries accepted by the canonical payload parser.
pub const MAX_ENTRY_COUNT: usize = 100_000;
/// Maximum UTF-8 byte length of an entry name.
pub const MAX_NAME_LENGTH: usize = 1_024;
/// Maximum UTF-8 byte length of a username.
pub const MAX_USERNAME_LENGTH: usize = 4_096;
/// Maximum UTF-8 byte length of a URL-like text field.
pub const MAX_URL_TEXT_LENGTH: usize = 8_192;
/// Maximum UTF-8 byte length of notes.
pub const MAX_NOTES_LENGTH: usize = 64 * 1_024;
/// Maximum UTF-8 byte length of a secondary-password hint.
pub const MAX_SECONDARY_HINT_LENGTH: usize = 4_096;
/// Maximum tag count for one entry.
pub const MAX_TAG_COUNT: usize = 128;
/// Maximum UTF-8 byte length of one tag.
pub const MAX_TAG_LENGTH: usize = 1_024;
/// Maximum ciphertext length of one current entry-secret payload.
pub const MAX_ENTRY_SECRET_CIPHERTEXT_LENGTH: usize = 1_024 * 1_024;

pub(crate) const ENTRY_EXPIRY_TAG_PREFIX: &str = "ciphernest.internal.expires-at-unix-ms=";
pub(crate) const ENTRY_CREDENTIAL_FILE_TAG_PREFIX: &str =
    "ciphernest.internal.credential-file-name=";

const STANDARD_PROTECTION: u8 = 0;
const SECONDARY_PASSWORD_PROTECTION: u8 = 1;
const SETTINGS_ENCODED_LENGTH: usize = 1 + 3 + 4 + 2 + 1 + 1 + 1 + 2 + 2;
const PAYLOAD_PREFIX_LENGTH: usize = 8 + 2 + SETTINGS_ENCODED_LENGTH + 4;
const MINIMUM_ENTRY_LENGTH: usize = 16 + 8 + 8 + 1 + (4 * 4) + 2 + 72 + 44 + 2;
const MINIMUM_HISTORY_LENGTH: usize = 16 + 8 + 1 + 24 + 4 + 16;
const MINIMUM_AUDIT_EVENT_LENGTH: usize = 16 + 8 + 8 + 1 + 1 + 1 + 2 + 32 + 32;

/// Strict validation or parsing failure for the canonical decrypted payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PayloadFormatError {
    /// The byte input ends before a declared fixed-width or length-prefixed value.
    Truncated,
    /// The payload signature does not match.
    InvalidMagic,
    /// The payload schema version is unsupported.
    UnsupportedSchemaVersion,
    /// A serialized collection exceeds its resource ceiling.
    TooManyEntries,
    /// A vault entry uses the reserved all-zero identifier.
    InvalidEntryId,
    /// Entries are duplicated or not encoded in ascending identifier order.
    EntriesNotCanonical,
    /// Creation and update timestamps are invalid or out of order.
    InvalidTimestamp,
    /// The protection-mode discriminator is unknown.
    UnsupportedProtectionMode,
    /// A protected entry has an invalid secondary-password descriptor.
    InvalidSecondaryDescriptor,
    /// Encoded Argon2id parameters are outside the accepted envelope.
    InvalidKdfParameters(KdfParameterError),
    /// A declared string is not valid UTF-8.
    InvalidUtf8,
    /// A mandatory name or tag is empty.
    EmptyRequiredText,
    /// An imported credential filename is not a single safe display name.
    InvalidCredentialFileName,
    /// A text field exceeds its field-specific byte ceiling.
    TextTooLong,
    /// A tag list exceeds its count ceiling.
    TooManyTags,
    /// Tags are duplicated or not encoded in strictly increasing byte order.
    TagsNotCanonical,
    /// A wrapped entry data key is not exactly 256 bits of ciphertext.
    InvalidWrappedDekLength,
    /// An entry-secret ciphertext exceeds its resource ceiling.
    EntrySecretTooLarge,
    /// A history list exceeds its per-entry count ceiling.
    TooManyHistorySnapshots,
    /// A history snapshot has an invalid ID or timestamp.
    InvalidHistoryEnvelope,
    /// History snapshots are duplicated or not encoded in ascending identifier order.
    HistoryNotCanonical,
    /// An encrypted previous secret exceeds its resource ceiling.
    HistoryCiphertextTooLarge,
    /// The audit log exceeds its event-count ceiling.
    TooManyAuditEvents,
    /// An audit event contains an unknown type, flag, field bit, ID, timestamp, or name shape.
    InvalidAuditEvent,
    /// Audit sequences, IDs, or previous-MAC links are not canonical.
    AuditNotCanonical,
    /// Encrypted vault settings are unknown, unsafe, or not canonically encoded.
    InvalidSettings(SettingsFormatError),
    /// The canonical decrypted payload exceeds the outer container payload ceiling.
    PayloadTooLarge,
    /// Bytes remain after the declared entries or an encoded length is inconsistent.
    LengthMismatch,
}

/// Secondary-password information that is safe to expose only after the outer vault is unlocked.
pub struct SecondaryPasswordDescriptorV1 {
    hint: String,
    kdf_parameters: KdfParameters,
    kdf_salt: [u8; ARGON2_SALT_LENGTH],
}

impl SecondaryPasswordDescriptorV1 {
    /// Creates a validated per-entry secondary-password descriptor.
    pub fn new(
        hint: String,
        kdf_parameters: KdfParameters,
        kdf_salt: [u8; ARGON2_SALT_LENGTH],
    ) -> Result<Self, PayloadFormatError> {
        validate_text(&hint, MAX_SECONDARY_HINT_LENGTH, false)?;
        if kdf_salt.iter().all(|byte| *byte == 0) {
            return Err(PayloadFormatError::InvalidSecondaryDescriptor);
        }
        Ok(Self {
            hint,
            kdf_parameters,
            kdf_salt,
        })
    }

    /// User-authored hint; it must never contain the secondary password itself.
    #[must_use]
    pub fn hint(&self) -> &str {
        &self.hint
    }

    /// Resource-bounded Argon2id parameters for this entry.
    #[must_use]
    pub const fn kdf_parameters(&self) -> KdfParameters {
        self.kdf_parameters
    }

    /// Independent 128-bit salt for this entry.
    #[must_use]
    pub const fn kdf_salt(&self) -> &[u8; ARGON2_SALT_LENGTH] {
        &self.kdf_salt
    }
}

impl fmt::Debug for SecondaryPasswordDescriptorV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecondaryPasswordDescriptorV1")
            .field("hint", &"[REDACTED]")
            .field("kdf_parameters", &self.kdf_parameters)
            .field("kdf_salt", &"[REDACTED]")
            .finish()
    }
}

/// Encryption policy encoded for one entry.
pub enum EntryProtectionDescriptorV1 {
    /// The entry DEK is wrapped by a KEK derived from the unlocked vault root key.
    Standard,
    /// The entry DEK also requires a key derived from a secondary password.
    SecondaryPassword(SecondaryPasswordDescriptorV1),
}

impl fmt::Debug for EntryProtectionDescriptorV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Standard => formatter.write_str("Standard"),
            Self::SecondaryPassword(_) => formatter.write_str("SecondaryPassword([REDACTED])"),
        }
    }
}

/// Metadata and encrypted material for one entry in the canonical outer payload.
///
/// Metadata is visible only after the outer vault is unlocked. The password remains inside
/// `secret_blob`, encrypted by the independently generated entry DEK.
pub struct EncryptedEntryV1 {
    entry_id: EntryId,
    created_at_unix_millis: u64,
    updated_at_unix_millis: u64,
    name: String,
    username: String,
    url_text: String,
    notes: String,
    tags: Vec<String>,
    protection: EntryProtectionDescriptorV1,
    wrapped_dek: AeadBlob,
    secret_blob: AeadBlob,
    history_snapshots: Vec<EncryptedHistoryV1>,
}

pub(crate) struct EncryptedEntryPartsV1 {
    pub entry_id: EntryId,
    pub created_at_unix_millis: u64,
    pub updated_at_unix_millis: u64,
    pub name: String,
    pub username: String,
    pub url_text: String,
    pub notes: String,
    pub tags: Vec<String>,
    pub protection: EntryProtectionDescriptorV1,
    pub wrapped_dek: AeadBlob,
    pub secret_blob: AeadBlob,
    pub history_snapshots: Vec<EncryptedHistoryV1>,
}

impl EncryptedEntryV1 {
    /// Creates an entry while enforcing every v1 resource and representation invariant.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        entry_id: EntryId,
        created_at_unix_millis: u64,
        updated_at_unix_millis: u64,
        name: String,
        username: String,
        url_text: String,
        notes: String,
        mut tags: Vec<String>,
        protection: EntryProtectionDescriptorV1,
        wrapped_dek: AeadBlob,
        secret_blob: AeadBlob,
        mut history_snapshots: Vec<EncryptedHistoryV1>,
    ) -> Result<Self, PayloadFormatError> {
        if entry_id.is_zero() {
            return Err(PayloadFormatError::InvalidEntryId);
        }
        if created_at_unix_millis == 0 || updated_at_unix_millis < created_at_unix_millis {
            return Err(PayloadFormatError::InvalidTimestamp);
        }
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
        // Tags are a set in v1. Sorting and deduplicating here gives callers one deterministic
        // representation; the parser separately rejects noncanonical serialized input.
        tags.sort_unstable_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
        tags.dedup_by(|left, right| left.as_bytes() == right.as_bytes());
        if wrapped_dek.ciphertext().len() != 32 {
            return Err(PayloadFormatError::InvalidWrappedDekLength);
        }
        if secret_blob.ciphertext().len() > MAX_ENTRY_SECRET_CIPHERTEXT_LENGTH {
            return Err(PayloadFormatError::EntrySecretTooLarge);
        }
        if history_snapshots.len() > MAX_HISTORY_COUNT {
            return Err(PayloadFormatError::TooManyHistorySnapshots);
        }
        history_snapshots.sort_unstable_by_key(EncryptedHistoryV1::history_id);
        if history_snapshots
            .windows(2)
            .any(|pair| pair[0].history_id() == pair[1].history_id())
        {
            return Err(PayloadFormatError::HistoryNotCanonical);
        }
        Ok(Self {
            entry_id,
            created_at_unix_millis,
            updated_at_unix_millis,
            name,
            username,
            url_text,
            notes,
            tags,
            protection,
            wrapped_dek,
            secret_blob,
            history_snapshots,
        })
    }

    /// Opaque entry identity used for key derivation and stable references.
    #[must_use]
    pub const fn entry_id(&self) -> EntryId {
        self.entry_id
    }

    /// Creation time as Unix epoch milliseconds.
    #[must_use]
    pub const fn created_at_unix_millis(&self) -> u64 {
        self.created_at_unix_millis
    }

    /// Last modification time as Unix epoch milliseconds.
    #[must_use]
    pub const fn updated_at_unix_millis(&self) -> u64 {
        self.updated_at_unix_millis
    }

    /// User-visible entry name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Optional username text.
    #[must_use]
    pub fn username(&self) -> &str {
        &self.username
    }

    /// Optional URL-like text. It is data only and must not be opened without separate policy.
    #[must_use]
    pub fn url_text(&self) -> &str {
        &self.url_text
    }

    /// Optional notes.
    #[must_use]
    pub fn notes(&self) -> &str {
        &self.notes
    }

    /// Sorted, duplicate-free tags.
    #[must_use]
    pub fn tags(&self) -> &[String] {
        &self.tags
    }

    /// Optional user-selected reminder deadline. Missing metadata means permanently valid.
    #[must_use]
    pub fn expires_at_unix_millis(&self) -> Option<u64> {
        let mut expiry = None;
        for tag in &self.tags {
            let Some(value) = tag.strip_prefix(ENTRY_EXPIRY_TAG_PREFIX) else {
                continue;
            };
            let value = value.parse::<u64>().ok().filter(|value| *value > 0)?;
            if expiry.replace(value).is_some() {
                return None;
            }
        }
        expiry
    }

    /// Optional original name when the encrypted password payload came from a UTF-8 text file.
    #[must_use]
    pub fn credential_file_name(&self) -> Option<&str> {
        let mut file_name = None;
        for tag in &self.tags {
            let Some(value) = tag.strip_prefix(ENTRY_CREDENTIAL_FILE_TAG_PREFIX) else {
                continue;
            };
            if value.is_empty() || file_name.replace(value).is_some() {
                return None;
            }
        }
        file_name
    }

    /// Entry protection policy and optional secondary-password descriptor.
    #[must_use]
    pub const fn protection(&self) -> &EntryProtectionDescriptorV1 {
        &self.protection
    }

    /// Authenticated wrapping of the entry's exact 256-bit DEK.
    #[must_use]
    pub const fn wrapped_dek(&self) -> &AeadBlob {
        &self.wrapped_dek
    }

    /// Current entry-secret ciphertext encrypted under the entry DEK.
    #[must_use]
    pub const fn secret_blob(&self) -> &AeadBlob {
        &self.secret_blob
    }

    /// Canonically ordered previous-password ciphertexts.
    #[must_use]
    pub fn history_snapshots(&self) -> &[EncryptedHistoryV1] {
        &self.history_snapshots
    }

    pub(crate) fn into_parts(self) -> EncryptedEntryPartsV1 {
        EncryptedEntryPartsV1 {
            entry_id: self.entry_id,
            created_at_unix_millis: self.created_at_unix_millis,
            updated_at_unix_millis: self.updated_at_unix_millis,
            name: self.name,
            username: self.username,
            url_text: self.url_text,
            notes: self.notes,
            tags: self.tags,
            protection: self.protection,
            wrapped_dek: self.wrapped_dek,
            secret_blob: self.secret_blob,
            history_snapshots: self.history_snapshots,
        }
    }
}

impl fmt::Debug for EncryptedEntryV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EncryptedEntryV1")
            .field("entry_id", &"[REDACTED]")
            .field("metadata", &"[REDACTED]")
            .field("protection", &self.protection)
            .field("wrapped_dek", &"[REDACTED]")
            .field("secret_blob", &"[REDACTED]")
            .field("history_snapshot_count", &self.history_snapshots.len())
            .finish()
    }
}

/// Canonically ordered v1 outer payload.
pub struct VaultPayloadV1 {
    settings: VaultSettingsV1,
    entries: Vec<EncryptedEntryV1>,
    audit_events: Vec<AuditEventV1>,
}

impl VaultPayloadV1 {
    /// Creates a payload and canonicalizes entry ordering by opaque ID.
    pub fn new(mut entries: Vec<EncryptedEntryV1>) -> Result<Self, PayloadFormatError> {
        canonicalize_entries(&mut entries)?;
        Ok(Self {
            settings: VaultSettingsV1::default(),
            entries,
            audit_events: Vec::new(),
        })
    }

    /// Creates a payload with a structurally canonical password-free audit chain.
    pub fn with_audit_events(
        mut entries: Vec<EncryptedEntryV1>,
        audit_events: Vec<AuditEventV1>,
    ) -> Result<Self, PayloadFormatError> {
        canonicalize_entries(&mut entries)?;
        validate_audit_structure(&audit_events)?;
        Ok(Self {
            settings: VaultSettingsV1::default(),
            entries,
            audit_events,
        })
    }

    /// Creates a payload with explicit settings and a structurally canonical audit chain.
    pub fn with_settings(
        settings: VaultSettingsV1,
        mut entries: Vec<EncryptedEntryV1>,
        audit_events: Vec<AuditEventV1>,
    ) -> Result<Self, PayloadFormatError> {
        canonicalize_entries(&mut entries)?;
        validate_audit_structure(&audit_events)?;
        Ok(Self {
            settings,
            entries,
            audit_events,
        })
    }

    /// Authenticated non-secret vault settings.
    #[must_use]
    pub const fn settings(&self) -> VaultSettingsV1 {
        self.settings
    }

    /// Canonically sorted entries.
    #[must_use]
    pub fn entries(&self) -> &[EncryptedEntryV1] {
        &self.entries
    }

    /// Sequence-ordered audit events. HMAC verification is a separate mandatory operation.
    #[must_use]
    pub fn audit_events(&self) -> &[AuditEventV1] {
        &self.audit_events
    }

    pub(crate) fn into_parts(self) -> (VaultSettingsV1, Vec<EncryptedEntryV1>, Vec<AuditEventV1>) {
        (self.settings, self.entries, self.audit_events)
    }
}

fn canonicalize_entries(entries: &mut [EncryptedEntryV1]) -> Result<(), PayloadFormatError> {
    if entries.len() > MAX_ENTRY_COUNT {
        return Err(PayloadFormatError::TooManyEntries);
    }
    entries.sort_unstable_by_key(EncryptedEntryV1::entry_id);
    if entries
        .windows(2)
        .any(|pair| pair[0].entry_id == pair[1].entry_id)
    {
        return Err(PayloadFormatError::EntriesNotCanonical);
    }
    Ok(())
}

fn validate_audit_structure(events: &[AuditEventV1]) -> Result<(), PayloadFormatError> {
    if events.len() > MAX_AUDIT_EVENT_COUNT {
        return Err(PayloadFormatError::TooManyAuditEvents);
    }
    let mut event_ids = HashSet::with_capacity(events.len());
    let mut expected_sequence = 1_u64;
    let mut expected_previous_mac = [0_u8; 32];
    for event in events {
        if event.sequence() != expected_sequence
            || event.previous_event_mac() != &expected_previous_mac
            || !event_ids.insert(event.event_id())
        {
            return Err(PayloadFormatError::AuditNotCanonical);
        }
        expected_sequence = expected_sequence
            .checked_add(1)
            .ok_or(PayloadFormatError::AuditNotCanonical)?;
        expected_previous_mac = *event.event_mac();
    }
    Ok(())
}

impl fmt::Debug for VaultPayloadV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VaultPayloadV1")
            .field("settings", &self.settings)
            .field("entry_count", &self.entries.len())
            .field("entries", &"[REDACTED]")
            .field("audit_event_count", &self.audit_events.len())
            .field("audit_events", &"[REDACTED]")
            .finish()
    }
}

/// Encodes one canonical decrypted payload with exact field order and big-endian integers.
pub fn encode_payload_v1(payload: &VaultPayloadV1) -> Result<Vec<u8>, PayloadFormatError> {
    let encoded_length = payload_encoded_length(payload)?;
    let entry_count =
        u32::try_from(payload.entries.len()).map_err(|_| PayloadFormatError::TooManyEntries)?;
    let mut encoded = Vec::with_capacity(encoded_length);
    encoded.extend_from_slice(&PAYLOAD_MAGIC);
    encoded.extend_from_slice(&PAYLOAD_SCHEMA_VERSION.to_be_bytes());
    encode_settings(&mut encoded, payload.settings);
    encoded.extend_from_slice(&entry_count.to_be_bytes());
    for entry in &payload.entries {
        encode_entry(&mut encoded, entry)?;
    }
    let audit_event_count = u32::try_from(payload.audit_events.len())
        .map_err(|_| PayloadFormatError::TooManyAuditEvents)?;
    encoded.extend_from_slice(&audit_event_count.to_be_bytes());
    for event in &payload.audit_events {
        encode_audit_event(&mut encoded, event)?;
    }
    debug_assert_eq!(encoded.len(), encoded_length);
    Ok(encoded)
}

/// Strictly parses a canonical decrypted payload.
pub fn decode_payload_v1(bytes: &[u8]) -> Result<VaultPayloadV1, PayloadFormatError> {
    if bytes.len() > MAX_ENCRYPTED_PAYLOAD_LENGTH {
        return Err(PayloadFormatError::PayloadTooLarge);
    }
    let mut reader = PayloadReader::new(bytes);
    if reader.take::<8>()? != PAYLOAD_MAGIC {
        return Err(PayloadFormatError::InvalidMagic);
    }
    if reader.u16()? != PAYLOAD_SCHEMA_VERSION {
        return Err(PayloadFormatError::UnsupportedSchemaVersion);
    }
    let settings = decode_settings(&mut reader)?;
    let entry_count =
        usize::try_from(reader.u32()?).map_err(|_| PayloadFormatError::TooManyEntries)?;
    if entry_count > MAX_ENTRY_COUNT {
        return Err(PayloadFormatError::TooManyEntries);
    }
    let minimum_entries_length = entry_count
        .checked_mul(MINIMUM_ENTRY_LENGTH)
        .ok_or(PayloadFormatError::LengthMismatch)?;
    if minimum_entries_length > reader.remaining() {
        return Err(PayloadFormatError::LengthMismatch);
    }

    let mut entries = Vec::new();
    let mut previous_entry_id = None;
    for _ in 0..entry_count {
        let entry = decode_entry(&mut reader)?;
        if previous_entry_id.is_some_and(|previous| previous >= entry.entry_id) {
            return Err(PayloadFormatError::EntriesNotCanonical);
        }
        previous_entry_id = Some(entry.entry_id);
        entries.push(entry);
    }
    let audit_event_count =
        usize::try_from(reader.u32()?).map_err(|_| PayloadFormatError::TooManyAuditEvents)?;
    if audit_event_count > MAX_AUDIT_EVENT_COUNT {
        return Err(PayloadFormatError::TooManyAuditEvents);
    }
    let minimum_audit_length = audit_event_count
        .checked_mul(MINIMUM_AUDIT_EVENT_LENGTH)
        .ok_or(PayloadFormatError::LengthMismatch)?;
    if minimum_audit_length > reader.remaining() {
        return Err(PayloadFormatError::LengthMismatch);
    }
    let mut audit_events = Vec::new();
    for _ in 0..audit_event_count {
        audit_events.push(decode_audit_event(&mut reader)?);
    }
    if !reader.is_finished() {
        return Err(PayloadFormatError::LengthMismatch);
    }
    VaultPayloadV1::with_settings(settings, entries, audit_events)
}

fn encode_settings(encoded: &mut Vec<u8>, settings: VaultSettingsV1) {
    encoded.push(settings.theme() as u8);
    encoded.extend_from_slice(&settings.accent_rgb());
    encoded.extend_from_slice(&settings.auto_lock_seconds().to_be_bytes());
    encoded.extend_from_slice(&settings.clipboard_clear_seconds().to_be_bytes());
    encoded.push(u8::from(settings.floating_ball_enabled()));
    encoded.push(u8::from(settings.motion_effects_enabled()));
    match settings.history_policy() {
        PasswordHistoryPolicyV1::Disabled => {
            encoded.push(0);
            encoded.extend_from_slice(&0_u16.to_be_bytes());
            encoded.extend_from_slice(&0_u16.to_be_bytes());
        }
        PasswordHistoryPolicyV1::Enabled {
            max_versions,
            max_age_days,
        } => {
            encoded.push(1);
            encoded.extend_from_slice(&max_versions.to_be_bytes());
            encoded.extend_from_slice(&max_age_days.to_be_bytes());
        }
    }
}

fn decode_settings(reader: &mut PayloadReader<'_>) -> Result<VaultSettingsV1, PayloadFormatError> {
    let theme = ThemeModeV1::from_byte(reader.u8()?).ok_or(PayloadFormatError::InvalidSettings(
        SettingsFormatError::UnsupportedTheme,
    ))?;
    let accent_rgb = reader.take::<3>()?;
    let auto_lock_seconds = reader.u32()?;
    let clipboard_clear_seconds = reader.u16()?;
    let floating_ball_enabled = match reader.u8()? {
        0 => false,
        1 => true,
        _ => {
            return Err(PayloadFormatError::InvalidSettings(
                SettingsFormatError::InvalidFloatingBallFlag,
            ));
        }
    };
    let motion_effects_enabled = match reader.u8()? {
        0 => false,
        1 => true,
        _ => {
            return Err(PayloadFormatError::InvalidSettings(
                SettingsFormatError::InvalidMotionEffectsFlag,
            ));
        }
    };
    let history_mode = reader.u8()?;
    let max_versions = reader.u16()?;
    let max_age_days = reader.u16()?;
    let history_policy = match history_mode {
        0 if max_versions == 0 && max_age_days == 0 => PasswordHistoryPolicyV1::Disabled,
        0 => {
            return Err(PayloadFormatError::InvalidSettings(
                SettingsFormatError::InvalidHistoryPolicy,
            ));
        }
        1 => PasswordHistoryPolicyV1::enabled(max_versions, max_age_days)
            .map_err(PayloadFormatError::InvalidSettings)?,
        _ => {
            return Err(PayloadFormatError::InvalidSettings(
                SettingsFormatError::InvalidHistoryPolicy,
            ));
        }
    };
    VaultSettingsV1::new(
        theme,
        accent_rgb,
        auto_lock_seconds,
        clipboard_clear_seconds,
        floating_ball_enabled,
        motion_effects_enabled,
        history_policy,
    )
    .map_err(PayloadFormatError::InvalidSettings)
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

fn payload_encoded_length(payload: &VaultPayloadV1) -> Result<usize, PayloadFormatError> {
    let mut length = PAYLOAD_PREFIX_LENGTH + 4;
    for entry in &payload.entries {
        length = length
            .checked_add(entry_encoded_length(entry)?)
            .ok_or(PayloadFormatError::PayloadTooLarge)?;
        if length > MAX_ENCRYPTED_PAYLOAD_LENGTH {
            return Err(PayloadFormatError::PayloadTooLarge);
        }
    }
    for event in &payload.audit_events {
        length = length
            .checked_add(audit_event_encoded_length(event)?)
            .ok_or(PayloadFormatError::PayloadTooLarge)?;
        if length > MAX_ENCRYPTED_PAYLOAD_LENGTH {
            return Err(PayloadFormatError::PayloadTooLarge);
        }
    }
    Ok(length)
}

fn audit_event_encoded_length(event: &AuditEventV1) -> Result<usize, PayloadFormatError> {
    let mut length = MINIMUM_AUDIT_EVENT_LENGTH;
    if event.entry_id().is_some() {
        length = length
            .checked_add(16)
            .ok_or(PayloadFormatError::PayloadTooLarge)?;
    }
    if let Some(name) = event.entry_name_snapshot() {
        length = length
            .checked_add(4)
            .and_then(|value| value.checked_add(name.len()))
            .ok_or(PayloadFormatError::PayloadTooLarge)?;
    }
    Ok(length)
}

fn entry_encoded_length(entry: &EncryptedEntryV1) -> Result<usize, PayloadFormatError> {
    let mut length = MINIMUM_ENTRY_LENGTH;
    for value in [&entry.name, &entry.username, &entry.url_text, &entry.notes] {
        length = length
            .checked_add(value.len())
            .ok_or(PayloadFormatError::PayloadTooLarge)?;
    }
    for tag in &entry.tags {
        length = length
            .checked_add(4)
            .and_then(|value| value.checked_add(tag.len()))
            .ok_or(PayloadFormatError::PayloadTooLarge)?;
    }
    if let EntryProtectionDescriptorV1::SecondaryPassword(descriptor) = &entry.protection {
        length = length
            .checked_add(4 + descriptor.hint.len() + 12 + ARGON2_SALT_LENGTH)
            .ok_or(PayloadFormatError::PayloadTooLarge)?;
    }
    length = length
        .checked_add(entry.secret_blob.ciphertext().len())
        .ok_or(PayloadFormatError::PayloadTooLarge)?;
    for snapshot in &entry.history_snapshots {
        length = length
            .checked_add(MINIMUM_HISTORY_LENGTH)
            .and_then(|value| value.checked_add(snapshot.secret_blob().ciphertext().len()))
            .ok_or(PayloadFormatError::PayloadTooLarge)?;
    }
    Ok(length)
}

fn encode_entry(encoded: &mut Vec<u8>, entry: &EncryptedEntryV1) -> Result<(), PayloadFormatError> {
    encoded.extend_from_slice(&entry.entry_id.into_bytes());
    encoded.extend_from_slice(&entry.created_at_unix_millis.to_be_bytes());
    encoded.extend_from_slice(&entry.updated_at_unix_millis.to_be_bytes());
    match &entry.protection {
        EntryProtectionDescriptorV1::Standard => encoded.push(STANDARD_PROTECTION),
        EntryProtectionDescriptorV1::SecondaryPassword(descriptor) => {
            encoded.push(SECONDARY_PASSWORD_PROTECTION);
            encode_text(encoded, &descriptor.hint)?;
            encoded.extend_from_slice(&descriptor.kdf_parameters.memory_kib().to_be_bytes());
            encoded.extend_from_slice(&descriptor.kdf_parameters.iterations().to_be_bytes());
            encoded.extend_from_slice(&descriptor.kdf_parameters.parallelism().to_be_bytes());
            encoded.extend_from_slice(&descriptor.kdf_salt);
        }
    }
    encode_text(encoded, &entry.name)?;
    encode_text(encoded, &entry.username)?;
    encode_text(encoded, &entry.url_text)?;
    encode_text(encoded, &entry.notes)?;
    let tag_count = u16::try_from(entry.tags.len()).map_err(|_| PayloadFormatError::TooManyTags)?;
    encoded.extend_from_slice(&tag_count.to_be_bytes());
    for tag in &entry.tags {
        encode_text(encoded, tag)?;
    }
    encode_fixed_key_blob(encoded, &entry.wrapped_dek);
    encode_variable_blob(encoded, &entry.secret_blob)?;
    let history_count = u16::try_from(entry.history_snapshots.len())
        .map_err(|_| PayloadFormatError::TooManyHistorySnapshots)?;
    encoded.extend_from_slice(&history_count.to_be_bytes());
    for snapshot in &entry.history_snapshots {
        encode_history(encoded, snapshot)?;
    }
    Ok(())
}

fn encode_text(encoded: &mut Vec<u8>, value: &str) -> Result<(), PayloadFormatError> {
    let length = u32::try_from(value.len()).map_err(|_| PayloadFormatError::TextTooLong)?;
    encoded.extend_from_slice(&length.to_be_bytes());
    encoded.extend_from_slice(value.as_bytes());
    Ok(())
}

fn encode_fixed_key_blob(encoded: &mut Vec<u8>, blob: &AeadBlob) {
    debug_assert_eq!(blob.ciphertext().len(), 32);
    encoded.extend_from_slice(blob.nonce());
    encoded.extend_from_slice(blob.ciphertext());
    encoded.extend_from_slice(blob.tag());
}

fn encode_variable_blob(encoded: &mut Vec<u8>, blob: &AeadBlob) -> Result<(), PayloadFormatError> {
    let length = u32::try_from(blob.ciphertext().len())
        .map_err(|_| PayloadFormatError::EntrySecretTooLarge)?;
    encoded.extend_from_slice(blob.nonce());
    encoded.extend_from_slice(&length.to_be_bytes());
    encoded.extend_from_slice(blob.ciphertext());
    encoded.extend_from_slice(blob.tag());
    Ok(())
}

fn decode_entry(reader: &mut PayloadReader<'_>) -> Result<EncryptedEntryV1, PayloadFormatError> {
    let entry_id = EntryId::from_bytes(reader.take::<16>()?);
    let created_at_unix_millis = reader.u64()?;
    let updated_at_unix_millis = reader.u64()?;
    let protection = match reader.u8()? {
        STANDARD_PROTECTION => EntryProtectionDescriptorV1::Standard,
        SECONDARY_PASSWORD_PROTECTION => {
            let hint = reader.text(MAX_SECONDARY_HINT_LENGTH, false)?;
            let kdf_parameters = KdfParameters::new(reader.u32()?, reader.u32()?, reader.u32()?)
                .map_err(PayloadFormatError::InvalidKdfParameters)?;
            let kdf_salt = reader.take::<ARGON2_SALT_LENGTH>()?;
            let descriptor = SecondaryPasswordDescriptorV1::new(hint, kdf_parameters, kdf_salt)?;
            EntryProtectionDescriptorV1::SecondaryPassword(descriptor)
        }
        _ => return Err(PayloadFormatError::UnsupportedProtectionMode),
    };
    let name = reader.text(MAX_NAME_LENGTH, true)?;
    let username = reader.text(MAX_USERNAME_LENGTH, false)?;
    let url_text = reader.text(MAX_URL_TEXT_LENGTH, false)?;
    let notes = reader.text(MAX_NOTES_LENGTH, false)?;
    let tag_count = usize::from(reader.u16()?);
    if tag_count > MAX_TAG_COUNT {
        return Err(PayloadFormatError::TooManyTags);
    }
    let mut tags = Vec::new();
    let mut previous_tag: Option<Vec<u8>> = None;
    for _ in 0..tag_count {
        let tag = reader.text(MAX_TAG_LENGTH, true)?;
        if previous_tag
            .as_deref()
            .is_some_and(|previous| previous >= tag.as_bytes())
        {
            return Err(PayloadFormatError::TagsNotCanonical);
        }
        previous_tag = Some(tag.as_bytes().to_vec());
        tags.push(tag);
    }
    let wrapped_dek = decode_fixed_key_blob(reader)?;
    let secret_blob = decode_variable_blob(reader)?;
    let history_count = usize::from(reader.u16()?);
    if history_count > MAX_HISTORY_COUNT {
        return Err(PayloadFormatError::TooManyHistorySnapshots);
    }
    let minimum_history_length = history_count
        .checked_mul(MINIMUM_HISTORY_LENGTH)
        .ok_or(PayloadFormatError::LengthMismatch)?;
    if minimum_history_length > reader.remaining() {
        return Err(PayloadFormatError::LengthMismatch);
    }
    let mut history_snapshots = Vec::new();
    let mut previous_history_id = None;
    for _ in 0..history_count {
        let snapshot = decode_history(reader)?;
        if previous_history_id.is_some_and(|previous| previous >= snapshot.history_id()) {
            return Err(PayloadFormatError::HistoryNotCanonical);
        }
        previous_history_id = Some(snapshot.history_id());
        history_snapshots.push(snapshot);
    }
    EncryptedEntryV1::new(
        entry_id,
        created_at_unix_millis,
        updated_at_unix_millis,
        name,
        username,
        url_text,
        notes,
        tags,
        protection,
        wrapped_dek,
        secret_blob,
        history_snapshots,
    )
}

fn encode_history(
    encoded: &mut Vec<u8>,
    snapshot: &EncryptedHistoryV1,
) -> Result<(), PayloadFormatError> {
    encoded.extend_from_slice(&snapshot.history_id().into_bytes());
    encoded.extend_from_slice(&snapshot.created_at_unix_millis().to_be_bytes());
    encoded.push(snapshot.reason() as u8);
    let blob = snapshot.secret_blob();
    let ciphertext_length = u32::try_from(blob.ciphertext().len())
        .map_err(|_| PayloadFormatError::HistoryCiphertextTooLarge)?;
    encoded.extend_from_slice(blob.nonce());
    encoded.extend_from_slice(&ciphertext_length.to_be_bytes());
    encoded.extend_from_slice(blob.ciphertext());
    encoded.extend_from_slice(blob.tag());
    Ok(())
}

fn decode_history(
    reader: &mut PayloadReader<'_>,
) -> Result<EncryptedHistoryV1, PayloadFormatError> {
    let history_id = HistoryId::from_bytes(reader.take::<16>()?);
    let created_at_unix_millis = reader.u64()?;
    let reason = HistoryReasonV1::from_byte(reader.u8()?)
        .ok_or(PayloadFormatError::InvalidHistoryEnvelope)?;
    let nonce = reader.take::<XCHACHA20_NONCE_LENGTH>()?;
    let ciphertext_length = usize::try_from(reader.u32()?)
        .map_err(|_| PayloadFormatError::HistoryCiphertextTooLarge)?;
    if ciphertext_length > MAX_HISTORY_CIPHERTEXT_LENGTH {
        return Err(PayloadFormatError::HistoryCiphertextTooLarge);
    }
    let ciphertext = reader.bytes(ciphertext_length)?.to_vec();
    let tag = reader.take::<XCHACHA20_TAG_LENGTH>()?;
    EncryptedHistoryV1::new(
        history_id,
        created_at_unix_millis,
        reason,
        AeadBlob::from_parts(nonce, ciphertext, tag),
    )
    .map_err(|error| match error {
        HistoryFormatError::CiphertextTooLarge => PayloadFormatError::HistoryCiphertextTooLarge,
        HistoryFormatError::InvalidHistoryId | HistoryFormatError::InvalidTimestamp => {
            PayloadFormatError::InvalidHistoryEnvelope
        }
    })
}

fn encode_audit_event(
    encoded: &mut Vec<u8>,
    event: &AuditEventV1,
) -> Result<(), PayloadFormatError> {
    encoded.extend_from_slice(&event.event_id().into_bytes());
    encoded.extend_from_slice(&event.sequence().to_be_bytes());
    encoded.extend_from_slice(&event.timestamp_unix_millis().to_be_bytes());
    encoded.push(event.event_type() as u8);
    match event.entry_id() {
        Some(entry_id) => {
            encoded.push(1);
            encoded.extend_from_slice(&entry_id.into_bytes());
        }
        None => encoded.push(0),
    }
    match event.entry_name_snapshot() {
        Some(name) => {
            encoded.push(1);
            encode_text(encoded, name)?;
        }
        None => encoded.push(0),
    }
    encoded.extend_from_slice(&event.changed_fields().bits().to_be_bytes());
    encoded.extend_from_slice(event.previous_event_mac());
    encoded.extend_from_slice(event.event_mac());
    Ok(())
}

fn decode_audit_event(reader: &mut PayloadReader<'_>) -> Result<AuditEventV1, PayloadFormatError> {
    let event_id = mmp_domain::AuditEventId::from_bytes(reader.take::<16>()?);
    let sequence = reader.u64()?;
    let timestamp_unix_millis = reader.u64()?;
    let event_type =
        AuditEventTypeV1::from_byte(reader.u8()?).ok_or(PayloadFormatError::InvalidAuditEvent)?;
    let entry_id = match reader.u8()? {
        0 => None,
        1 => Some(EntryId::from_bytes(reader.take::<16>()?)),
        _ => return Err(PayloadFormatError::InvalidAuditEvent),
    };
    let entry_name_snapshot = match reader.u8()? {
        0 => None,
        1 => Some(reader.text(MAX_AUDIT_NAME_LENGTH, true)?),
        _ => return Err(PayloadFormatError::InvalidAuditEvent),
    };
    let changed_fields = AuditChangedFieldsV1::from_bits(reader.u16()?)
        .ok_or(PayloadFormatError::InvalidAuditEvent)?;
    let previous_event_mac = reader.take::<32>()?;
    let event_mac = reader.take::<32>()?;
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
    .map_err(|error| match error {
        AuditLogError::InvalidEvent
        | AuditLogError::InvalidName
        | AuditLogError::InvalidChangedFields => PayloadFormatError::InvalidAuditEvent,
        AuditLogError::BrokenSequence
        | AuditLogError::BrokenChain
        | AuditLogError::AuthenticationFailed
        | AuditLogError::SequenceOverflow => PayloadFormatError::AuditNotCanonical,
    })
}

fn decode_fixed_key_blob(reader: &mut PayloadReader<'_>) -> Result<AeadBlob, PayloadFormatError> {
    let nonce = reader.take::<XCHACHA20_NONCE_LENGTH>()?;
    let ciphertext = reader.take::<32>()?.to_vec();
    let tag = reader.take::<XCHACHA20_TAG_LENGTH>()?;
    Ok(AeadBlob::from_parts(nonce, ciphertext, tag))
}

fn decode_variable_blob(reader: &mut PayloadReader<'_>) -> Result<AeadBlob, PayloadFormatError> {
    let nonce = reader.take::<XCHACHA20_NONCE_LENGTH>()?;
    let ciphertext_length =
        usize::try_from(reader.u32()?).map_err(|_| PayloadFormatError::EntrySecretTooLarge)?;
    if ciphertext_length > MAX_ENTRY_SECRET_CIPHERTEXT_LENGTH {
        return Err(PayloadFormatError::EntrySecretTooLarge);
    }
    let ciphertext = reader.bytes(ciphertext_length)?.to_vec();
    let tag = reader.take::<XCHACHA20_TAG_LENGTH>()?;
    Ok(AeadBlob::from_parts(nonce, ciphertext, tag))
}

struct PayloadReader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> PayloadReader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn take<const LENGTH: usize>(&mut self) -> Result<[u8; LENGTH], PayloadFormatError> {
        self.bytes(LENGTH)?
            .try_into()
            .map_err(|_| PayloadFormatError::Truncated)
    }

    fn bytes(&mut self, length: usize) -> Result<&'a [u8], PayloadFormatError> {
        let end = self
            .offset
            .checked_add(length)
            .ok_or(PayloadFormatError::Truncated)?;
        let bytes = self
            .bytes
            .get(self.offset..end)
            .ok_or(PayloadFormatError::Truncated)?;
        self.offset = end;
        Ok(bytes)
    }

    fn u8(&mut self) -> Result<u8, PayloadFormatError> {
        Ok(self.take::<1>()?[0])
    }

    fn u16(&mut self) -> Result<u16, PayloadFormatError> {
        Ok(u16::from_be_bytes(self.take()?))
    }

    fn u32(&mut self) -> Result<u32, PayloadFormatError> {
        Ok(u32::from_be_bytes(self.take()?))
    }

    fn u64(&mut self) -> Result<u64, PayloadFormatError> {
        Ok(u64::from_be_bytes(self.take()?))
    }

    fn text(
        &mut self,
        maximum_length: usize,
        required: bool,
    ) -> Result<String, PayloadFormatError> {
        let length = usize::try_from(self.u32()?).map_err(|_| PayloadFormatError::TextTooLong)?;
        if length > maximum_length {
            return Err(PayloadFormatError::TextTooLong);
        }
        if required && length == 0 {
            return Err(PayloadFormatError::EmptyRequiredText);
        }
        let bytes = self.bytes(length)?;
        let value = core::str::from_utf8(bytes).map_err(|_| PayloadFormatError::InvalidUtf8)?;
        Ok(value.to_owned())
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.offset)
    }

    const fn is_finished(&self) -> bool {
        self.offset == self.bytes.len()
    }
}

#[cfg(test)]
mod tests {
    use mmp_crypto::{AeadBlob, KDF_MIN_ITERATIONS, KDF_MIN_MEMORY_KIB, KdfParameters, SecretKey};
    use mmp_domain::{AuditEventId, EntryId, HistoryId};

    use crate::{
        AuditChangedFieldsV1, AuditEventTypeV1, AuditLogError, EncryptedHistoryV1, HistoryReasonV1,
        create_next_audit_event_v1, verify_audit_chain_v1,
    };

    use super::{
        ENTRY_CREDENTIAL_FILE_TAG_PREFIX, ENTRY_EXPIRY_TAG_PREFIX, EncryptedEntryV1,
        EntryProtectionDescriptorV1, PAYLOAD_MAGIC, PAYLOAD_PREFIX_LENGTH, PayloadFormatError,
        SecondaryPasswordDescriptorV1, VaultPayloadV1, decode_payload_v1, encode_payload_v1,
        entry_encoded_length,
    };

    fn key_blob(seed: u8) -> AeadBlob {
        AeadBlob::from_parts(
            [seed; 24],
            vec![seed.wrapping_add(1); 32],
            [seed.wrapping_add(2); 16],
        )
    }

    fn secret_blob(seed: u8) -> AeadBlob {
        AeadBlob::from_parts(
            [seed; 24],
            vec![seed.wrapping_add(1); 19],
            [seed.wrapping_add(2); 16],
        )
    }

    fn entry(id: u128, protection: EntryProtectionDescriptorV1) -> EncryptedEntryV1 {
        entry_with_history(id, protection, Vec::new())
    }

    fn entry_with_history(
        id: u128,
        protection: EntryProtectionDescriptorV1,
        history_snapshots: Vec<EncryptedHistoryV1>,
    ) -> EncryptedEntryV1 {
        EncryptedEntryV1::new(
            EntryId::from_u128(id),
            1_700_000_000_000,
            1_700_000_000_100,
            format!("synthetic entry {id}"),
            "fixture-user".to_owned(),
            "https://example.invalid/fixture".to_owned(),
            "public synthetic note".to_owned(),
            vec!["work".to_owned(), "fixture".to_owned(), "work".to_owned()],
            protection,
            key_blob(id as u8),
            secret_blob(id as u8),
            history_snapshots,
        )
        .unwrap_or_else(|error| panic!("entry fixture invalid: {error:?}"))
    }

    fn minimum_parameters() -> KdfParameters {
        KdfParameters::new(KDF_MIN_MEMORY_KIB, KDF_MIN_ITERATIONS, 1)
            .unwrap_or_else(|error| panic!("test KDF parameters rejected: {error:?}"))
    }

    #[test]
    fn canonical_round_trip_sorts_entries_and_set_like_tags() {
        let payload = VaultPayloadV1::new(vec![
            entry(2, EntryProtectionDescriptorV1::Standard),
            entry(1, EntryProtectionDescriptorV1::Standard),
        ])
        .unwrap_or_else(|error| panic!("payload fixture invalid: {error:?}"));
        let encoded = encode_payload_v1(&payload)
            .unwrap_or_else(|error| panic!("payload encoding failed: {error:?}"));
        let decoded = decode_payload_v1(&encoded)
            .unwrap_or_else(|error| panic!("payload decoding failed: {error:?}"));
        let reencoded = encode_payload_v1(&decoded)
            .unwrap_or_else(|error| panic!("payload re-encoding failed: {error:?}"));

        assert_eq!(&encoded[..8], &PAYLOAD_MAGIC);
        assert_eq!(encoded, reencoded);
        assert_eq!(decoded.entries()[0].entry_id(), EntryId::from_u128(1));
        assert_eq!(decoded.entries()[1].entry_id(), EntryId::from_u128(2));
        assert_eq!(
            decoded.entries()[0].tags(),
            &["fixture".to_owned(), "work".to_owned()]
        );
    }

    #[test]
    fn missing_expiry_is_permanent_and_tagged_expiry_survives_round_trip() {
        let deadline = 1_800_000_000_000_u64;
        let expiring = EncryptedEntryV1::new(
            EntryId::from_u128(3),
            1_700_000_000_000,
            1_700_000_000_100,
            "synthetic expiring entry".to_owned(),
            String::new(),
            String::new(),
            String::new(),
            vec![format!("{ENTRY_EXPIRY_TAG_PREFIX}{deadline}")],
            EntryProtectionDescriptorV1::Standard,
            key_blob(3),
            secret_blob(3),
            Vec::new(),
        )
        .unwrap_or_else(|error| panic!("expiring entry invalid: {error:?}"));
        let payload = VaultPayloadV1::new(vec![
            entry(2, EntryProtectionDescriptorV1::Standard),
            expiring,
        ])
        .unwrap_or_else(|error| panic!("expiry payload invalid: {error:?}"));
        let decoded = decode_payload_v1(
            &encode_payload_v1(&payload)
                .unwrap_or_else(|error| panic!("expiry encoding failed: {error:?}")),
        )
        .unwrap_or_else(|error| panic!("expiry decoding failed: {error:?}"));

        assert_eq!(decoded.entries()[0].expires_at_unix_millis(), None);
        assert_eq!(
            decoded.entries()[1].expires_at_unix_millis(),
            Some(deadline)
        );
    }

    #[test]
    fn credential_file_name_survives_canonical_payload_round_trip() {
        let file_entry = EncryptedEntryV1::new(
            EntryId::from_u128(4),
            1_700_000_000_000,
            1_700_000_000_100,
            "synthetic file entry".to_owned(),
            String::new(),
            String::new(),
            String::new(),
            vec![format!(
                "{ENTRY_CREDENTIAL_FILE_TAG_PREFIX}github-recovery-codes.txt"
            )],
            EntryProtectionDescriptorV1::Standard,
            key_blob(4),
            secret_blob(4),
            Vec::new(),
        )
        .unwrap_or_else(|error| panic!("file entry invalid: {error:?}"));
        let payload = VaultPayloadV1::new(vec![file_entry])
            .unwrap_or_else(|error| panic!("file payload invalid: {error:?}"));
        let decoded = decode_payload_v1(
            &encode_payload_v1(&payload)
                .unwrap_or_else(|error| panic!("file payload encoding failed: {error:?}")),
        )
        .unwrap_or_else(|error| panic!("file payload decoding failed: {error:?}"));

        assert_eq!(
            decoded.entries()[0].credential_file_name(),
            Some("github-recovery-codes.txt")
        );
    }

    #[test]
    fn protected_descriptor_round_trips_without_exposing_entry_secret() {
        let descriptor = SecondaryPasswordDescriptorV1::new(
            "Which synthetic teacher?".to_owned(),
            minimum_parameters(),
            [0x81; 16],
        )
        .unwrap_or_else(|error| panic!("secondary descriptor invalid: {error:?}"));
        let payload = VaultPayloadV1::new(vec![entry(
            7,
            EntryProtectionDescriptorV1::SecondaryPassword(descriptor),
        )])
        .unwrap_or_else(|error| panic!("payload fixture invalid: {error:?}"));
        let encoded = encode_payload_v1(&payload)
            .unwrap_or_else(|error| panic!("payload encoding failed: {error:?}"));
        let decoded = decode_payload_v1(&encoded)
            .unwrap_or_else(|error| panic!("payload decoding failed: {error:?}"));

        let EntryProtectionDescriptorV1::SecondaryPassword(descriptor) =
            decoded.entries()[0].protection()
        else {
            panic!("protected entry decoded as standard")
        };
        assert_eq!(descriptor.hint(), "Which synthetic teacher?");
        assert_eq!(descriptor.kdf_salt(), &[0x81; 16]);
        assert_eq!(decoded.entries()[0].secret_blob().ciphertext().len(), 19);
        let debug = format!("{:?}", decoded.entries()[0]);
        assert!(debug.contains("SecondaryPassword([REDACTED])"));
        assert!(!debug.contains("synthetic entry"));
        assert!(!debug.contains("Which synthetic teacher?"));
    }

    #[test]
    fn encrypted_history_round_trips_in_canonical_id_order() {
        let history = vec![
            EncryptedHistoryV1::new(
                HistoryId::from_u128(2),
                1_700_000_000_020,
                HistoryReasonV1::GeneratedReplacement,
                secret_blob(0x42),
            )
            .unwrap_or_else(|error| panic!("history fixture invalid: {error:?}")),
            EncryptedHistoryV1::new(
                HistoryId::from_u128(1),
                1_700_000_000_010,
                HistoryReasonV1::ManualChange,
                secret_blob(0x41),
            )
            .unwrap_or_else(|error| panic!("history fixture invalid: {error:?}")),
        ];
        let payload = VaultPayloadV1::new(vec![entry_with_history(
            9,
            EntryProtectionDescriptorV1::Standard,
            history,
        )])
        .unwrap_or_else(|error| panic!("payload fixture invalid: {error:?}"));
        let encoded = encode_payload_v1(&payload)
            .unwrap_or_else(|error| panic!("payload encoding failed: {error:?}"));
        let decoded = decode_payload_v1(&encoded)
            .unwrap_or_else(|error| panic!("payload decoding failed: {error:?}"));
        let snapshots = decoded.entries()[0].history_snapshots();

        assert_eq!(snapshots.len(), 2);
        assert_eq!(snapshots[0].history_id(), HistoryId::from_u128(1));
        assert_eq!(snapshots[1].history_id(), HistoryId::from_u128(2));
        assert_eq!(snapshots[0].reason(), HistoryReasonV1::ManualChange);
        assert_eq!(
            encode_payload_v1(&decoded)
                .unwrap_or_else(|error| panic!("payload re-encoding failed: {error:?}")),
            encoded
        );
    }

    #[test]
    fn password_free_audit_chain_round_trips_and_detects_mac_tampering() {
        let audit_key = SecretKey::from_bytes([0x73; 32]);
        let first = create_next_audit_event_v1(
            &audit_key,
            None,
            AuditEventId::from_u128(1),
            1_700_000_000_001,
            AuditEventTypeV1::MasterPasswordChanged,
            None,
            None,
            AuditChangedFieldsV1::MASTER_PASSWORD,
        )
        .unwrap_or_else(|error| panic!("audit fixture invalid: {error:?}"));
        let second = create_next_audit_event_v1(
            &audit_key,
            Some(&first),
            AuditEventId::from_u128(2),
            1_700_000_000_002,
            AuditEventTypeV1::EntryModified,
            Some(EntryId::from_u128(7)),
            Some("synthetic entry".to_owned()),
            AuditChangedFieldsV1::PASSWORD,
        )
        .unwrap_or_else(|error| panic!("audit fixture invalid: {error:?}"));
        let payload = VaultPayloadV1::with_audit_events(
            vec![entry(7, EntryProtectionDescriptorV1::Standard)],
            vec![first, second],
        )
        .unwrap_or_else(|error| panic!("payload fixture invalid: {error:?}"));
        let encoded = encode_payload_v1(&payload)
            .unwrap_or_else(|error| panic!("payload encoding failed: {error:?}"));
        let decoded = decode_payload_v1(&encoded)
            .unwrap_or_else(|error| panic!("payload decoding failed: {error:?}"));

        assert_eq!(decoded.audit_events().len(), 2);
        assert_eq!(
            verify_audit_chain_v1(&audit_key, decoded.audit_events()),
            Ok(())
        );

        let mut tampered_mac = encoded;
        let last = tampered_mac
            .last_mut()
            .unwrap_or_else(|| panic!("encoded audit fixture was empty"));
        *last ^= 1;
        let decoded_tampered = decode_payload_v1(&tampered_mac)
            .unwrap_or_else(|error| panic!("structural audit decoding failed: {error:?}"));
        assert_eq!(
            verify_audit_chain_v1(&audit_key, decoded_tampered.audit_events()),
            Err(AuditLogError::AuthenticationFailed)
        );
    }

    #[test]
    fn parser_rejects_noncanonical_or_ambiguous_encodings() {
        let payload = VaultPayloadV1::new(vec![
            entry(1, EntryProtectionDescriptorV1::Standard),
            entry(2, EntryProtectionDescriptorV1::Standard),
        ])
        .unwrap_or_else(|error| panic!("payload fixture invalid: {error:?}"));
        let encoded = encode_payload_v1(&payload)
            .unwrap_or_else(|error| panic!("payload encoding failed: {error:?}"));

        let mut unsupported = encoded.clone();
        unsupported[8..10].copy_from_slice(&2_u16.to_be_bytes());
        assert_eq!(
            decode_payload_v1(&unsupported).map(|_| ()),
            Err(PayloadFormatError::UnsupportedSchemaVersion)
        );

        let mut trailing = encoded.clone();
        trailing.push(0);
        assert_eq!(
            decode_payload_v1(&trailing).map(|_| ()),
            Err(PayloadFormatError::LengthMismatch)
        );

        let second_entry_offset = PAYLOAD_PREFIX_LENGTH
            + entry_encoded_length(&payload.entries()[0])
                .unwrap_or_else(|error| panic!("entry length failed: {error:?}"));
        let mut duplicate = encoded.clone();
        duplicate[second_entry_offset..second_entry_offset + 16]
            .copy_from_slice(&EntryId::from_u128(1).into_bytes());
        assert_eq!(
            decode_payload_v1(&duplicate).map(|_| ()),
            Err(PayloadFormatError::EntriesNotCanonical)
        );

        let protection_offset = PAYLOAD_PREFIX_LENGTH + 16 + 8 + 8;
        let mut unknown_protection = encoded;
        unknown_protection[protection_offset] = 99;
        assert_eq!(
            decode_payload_v1(&unknown_protection).map(|_| ()),
            Err(PayloadFormatError::UnsupportedProtectionMode)
        );

        let empty_payload = VaultPayloadV1::new(Vec::new())
            .unwrap_or_else(|error| panic!("empty payload fixture invalid: {error:?}"));
        let encoded_settings = encode_payload_v1(&empty_payload)
            .unwrap_or_else(|error| panic!("settings fixture encoding failed: {error:?}"));
        let mut unknown_theme = encoded_settings.clone();
        unknown_theme[10] = 99;
        assert_eq!(
            decode_payload_v1(&unknown_theme).map(|_| ()),
            Err(PayloadFormatError::InvalidSettings(
                crate::SettingsFormatError::UnsupportedTheme
            ))
        );
        let mut invalid_boolean = encoded_settings.clone();
        invalid_boolean[20] = 2;
        assert_eq!(
            decode_payload_v1(&invalid_boolean).map(|_| ()),
            Err(PayloadFormatError::InvalidSettings(
                crate::SettingsFormatError::InvalidFloatingBallFlag
            ))
        );
        let mut invalid_motion_boolean = encoded_settings.clone();
        invalid_motion_boolean[21] = 2;
        assert_eq!(
            decode_payload_v1(&invalid_motion_boolean).map(|_| ()),
            Err(PayloadFormatError::InvalidSettings(
                crate::SettingsFormatError::InvalidMotionEffectsFlag
            ))
        );
        let mut noncanonical_disabled_history = encoded_settings;
        noncanonical_disabled_history[23..25].copy_from_slice(&1_u16.to_be_bytes());
        assert_eq!(
            decode_payload_v1(&noncanonical_disabled_history).map(|_| ()),
            Err(PayloadFormatError::InvalidSettings(
                crate::SettingsFormatError::InvalidHistoryPolicy
            ))
        );
    }

    #[test]
    fn constructors_reject_reserved_ids_bad_times_and_invalid_key_envelopes() {
        assert_eq!(
            SecondaryPasswordDescriptorV1::new(String::new(), minimum_parameters(), [0; 16])
                .map(|_| ()),
            Err(PayloadFormatError::InvalidSecondaryDescriptor)
        );

        let invalid = EncryptedEntryV1::new(
            EntryId::from_u128(0),
            2,
            1,
            "name".to_owned(),
            String::new(),
            String::new(),
            String::new(),
            Vec::new(),
            EntryProtectionDescriptorV1::Standard,
            AeadBlob::from_parts([1; 24], vec![2; 31], [3; 16]),
            secret_blob(4),
            Vec::new(),
        );
        assert_eq!(invalid.map(|_| ()), Err(PayloadFormatError::InvalidEntryId));

        let invalid = EncryptedEntryV1::new(
            EntryId::from_u128(1),
            2,
            1,
            "name".to_owned(),
            String::new(),
            String::new(),
            String::new(),
            Vec::new(),
            EntryProtectionDescriptorV1::Standard,
            key_blob(4),
            secret_blob(4),
            Vec::new(),
        );
        assert_eq!(
            invalid.map(|_| ()),
            Err(PayloadFormatError::InvalidTimestamp)
        );

        let invalid = EncryptedEntryV1::new(
            EntryId::from_u128(1),
            1,
            2,
            "name".to_owned(),
            String::new(),
            String::new(),
            String::new(),
            Vec::new(),
            EntryProtectionDescriptorV1::Standard,
            AeadBlob::from_parts([1; 24], vec![2; 31], [3; 16]),
            secret_blob(4),
            Vec::new(),
        );
        assert_eq!(
            invalid.map(|_| ()),
            Err(PayloadFormatError::InvalidWrappedDekLength)
        );
    }
}
