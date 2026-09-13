//! Strict encrypted vault-format prototype.
//!
//! Version 1 currently seals canonical settings, entry, history, and password-free audit
//! structures under a random root key. It deliberately omits migrations, recovery selection UI,
//! protected-entry UI authorization, long-running coverage-guided fuzzing, and independent review,
//! so it remains unsuitable for real credentials. A bounded deterministic adversarial corpus runs
//! in normal CI.

#![forbid(unsafe_code)]

#[cfg(test)]
mod adversarial;
mod audit;
mod codec;
mod entry_crypto;
mod entry_secret;
mod history;
mod payload;
mod picture_unlock;
mod settings;
mod structured;
mod transactions;

pub use audit::{
    AuditChangedFieldsV1, AuditEventTypeV1, AuditEventV1, AuditLogError, MAX_AUDIT_EVENT_COUNT,
    MAX_AUDIT_NAME_LENGTH, create_next_audit_event_v1, verify_audit_chain_v1,
};
pub use codec::{
    CONTAINER_VERSION, HEADER_LENGTH, MAGIC, MAX_ENCRYPTED_PAYLOAD_LENGTH, OpenedVault,
    VaultFormatError, create_vault_v1, open_vault_v1, replace_vault_payload_v1,
    rewrap_master_password_v1,
};
pub use entry_crypto::{
    EntryCryptographicError, open_current_entry_secret_v1, open_history_entry_secret_v1,
    open_protected_entry_dek_v1, open_standard_entry_dek_v1, seal_current_entry_secret_v1,
    seal_history_entry_secret_v1, wrap_protected_entry_dek_v1, wrap_standard_entry_dek_v1,
};
pub use entry_secret::{
    ENTRY_SECRET_MAGIC, ENTRY_SECRET_SCHEMA_VERSION, EntrySecretFormatError, EntrySecretV1,
    MAX_TEXT_PASSWORD_LENGTH, decode_entry_secret_v1, encode_entry_secret_v1,
};
pub use history::{
    EncryptedHistoryV1, HistoryFormatError, HistoryReasonV1, MAX_HISTORY_CIPHERTEXT_LENGTH,
    MAX_HISTORY_COUNT,
};
pub use payload::{
    EncryptedEntryV1, EntryProtectionDescriptorV1, MAX_ENTRY_COUNT,
    MAX_ENTRY_SECRET_CIPHERTEXT_LENGTH, MAX_NAME_LENGTH, MAX_NOTES_LENGTH,
    MAX_SECONDARY_HINT_LENGTH, MAX_TAG_COUNT, MAX_TAG_LENGTH, MAX_URL_TEXT_LENGTH,
    MAX_USERNAME_LENGTH, PAYLOAD_MAGIC, PAYLOAD_SCHEMA_VERSION, PayloadFormatError,
    SecondaryPasswordDescriptorV1, VaultPayloadV1, decode_payload_v1, encode_payload_v1,
};
pub use picture_unlock::{
    MAX_PICTURE_GESTURE_INPUT_LENGTH, MAX_PICTURE_UNLOCK_IMAGE_LENGTH,
    MAX_WRAPPED_RECOVERY_PASSWORD_LENGTH, OpenedPictureUnlockV1, PICTURE_UNLOCK_HEADER_LENGTH,
    PICTURE_UNLOCK_MAGIC, PICTURE_UNLOCK_VERSION, PictureUnlockCreationError,
    PictureUnlockFormatError, PictureUnlockOpenError, PictureUnlockPublicInfoV1,
    create_picture_unlock_v1, inspect_picture_unlock_v1, open_picture_unlock_v1,
};
pub use settings::{
    MAX_AUTO_LOCK_SECONDS, MAX_CLIPBOARD_CLEAR_SECONDS, MAX_HISTORY_AGE_DAYS, MAX_HISTORY_VERSIONS,
    MIN_AUTO_LOCK_SECONDS, MIN_CLIPBOARD_CLEAR_SECONDS, PasswordHistoryPolicyV1,
    SettingsFormatError, ThemeModeV1, VaultSettingsV1,
};
pub use structured::{
    OpenedStructuredVaultV1, StructuredVaultError, create_structured_vault_v1,
    open_structured_vault_v1, open_structured_vault_with_authenticated_root_v1,
    prepare_master_password_change_v1, replace_structured_vault_payload_v1,
};
pub use transactions::{
    EntryMetadataV1, EntryModificationCredentialV1, EntryProtectionChangeV1,
    HistoryPruneSelectionV1, NewEntryProtectionV1, PasswordReplacementV1, VaultMutationErrorV1,
    prepare_change_entry_protection_v1, prepare_change_settings_from_authenticated_open_v1,
    prepare_change_settings_v1, prepare_create_entry_from_authenticated_open_v1,
    prepare_create_entry_v1, prepare_delete_entry_from_authenticated_open_v1,
    prepare_delete_entry_v1, prepare_modify_entry_from_authenticated_open_v1,
    prepare_modify_entry_v1, prepare_prune_entry_history_from_authenticated_open_v1,
    prepare_prune_entry_history_v1, prepare_restore_entry_history_from_authenticated_open_v1,
    prepare_restore_entry_history_v1, prepare_restore_vault_from_recovery_v1,
};
