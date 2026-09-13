use mmp_crypto::{
    AeadBlob, CryptoError, SecretKey, derive_ordinary_entry_kek, derive_protected_entry_kek, open,
    open_key, seal_key_with_random_nonce, seal_with_random_nonce,
};
use mmp_domain::{CryptographicRandomSource, EntryId, HistoryId, VaultId};

use crate::{
    EncryptedHistoryV1, EntrySecretFormatError, EntrySecretV1, HistoryFormatError, HistoryReasonV1,
    decode_entry_secret_v1, encode_entry_secret_v1,
};

const STANDARD_DEK_CONTEXT: &[u8] = b"CipherNest standard entry DEK AAD v1";
const PROTECTED_DEK_CONTEXT: &[u8] = b"CipherNest protected entry DEK AAD v1";
const CURRENT_SECRET_CONTEXT: &[u8] = b"CipherNest current entry secret AAD v1";
const HISTORY_SECRET_CONTEXT: &[u8] = b"CipherNest history entry secret AAD v1";

/// Failure while wrapping a DEK or sealing/opening a canonical entry secret.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntryCryptographicError {
    /// The operating-system cryptographic random source failed.
    RandomSourceFailed,
    /// Authentication, encryption, or key derivation failed.
    CryptographicFailure,
    /// An authenticated current or previous plaintext is not a valid entry-secret schema.
    InvalidEntrySecret(EntrySecretFormatError),
    /// The requested encrypted history envelope has invalid public fields.
    InvalidHistory(HistoryFormatError),
    /// A history snapshot may contain only the previous confirmed password, never pending state.
    PendingPasswordNotAllowedInHistory,
}

/// Wraps an entry DEK using only the unlocked vault root key and the standard-entry domain.
pub fn wrap_standard_entry_dek_v1<R>(
    root_key: &SecretKey,
    vault_id: VaultId,
    entry_id: EntryId,
    entry_dek: &SecretKey,
    random: &mut R,
) -> Result<AeadBlob, EntryCryptographicError>
where
    R: CryptographicRandomSource,
{
    let kek = derive_ordinary_entry_kek(root_key, entry_id).map_err(map_crypto_error)?;
    let aad = entry_binding(STANDARD_DEK_CONTEXT, vault_id, entry_id);
    seal_key_with_random_nonce(&kek, entry_dek, &aad, random).map_err(map_crypto_error)
}

/// Authenticates and unwraps a standard entry DEK.
pub fn open_standard_entry_dek_v1(
    root_key: &SecretKey,
    vault_id: VaultId,
    entry_id: EntryId,
    wrapped_dek: &AeadBlob,
) -> Result<SecretKey, EntryCryptographicError> {
    let kek = derive_ordinary_entry_kek(root_key, entry_id).map_err(map_crypto_error)?;
    let aad = entry_binding(STANDARD_DEK_CONTEXT, vault_id, entry_id);
    open_key(&kek, wrapped_dek, &aad).map_err(map_crypto_error)
}

/// Wraps a protected entry DEK with a KEK that depends on root and secondary-password keys.
pub fn wrap_protected_entry_dek_v1<R>(
    root_key: &SecretKey,
    secondary_key: &SecretKey,
    vault_id: VaultId,
    entry_id: EntryId,
    entry_dek: &SecretKey,
    random: &mut R,
) -> Result<AeadBlob, EntryCryptographicError>
where
    R: CryptographicRandomSource,
{
    let kek =
        derive_protected_entry_kek(root_key, secondary_key, entry_id).map_err(map_crypto_error)?;
    let aad = entry_binding(PROTECTED_DEK_CONTEXT, vault_id, entry_id);
    seal_key_with_random_nonce(&kek, entry_dek, &aad, random).map_err(map_crypto_error)
}

/// Authenticates and unwraps a protected entry DEK after secondary-password derivation.
pub fn open_protected_entry_dek_v1(
    root_key: &SecretKey,
    secondary_key: &SecretKey,
    vault_id: VaultId,
    entry_id: EntryId,
    wrapped_dek: &AeadBlob,
) -> Result<SecretKey, EntryCryptographicError> {
    let kek =
        derive_protected_entry_kek(root_key, secondary_key, entry_id).map_err(map_crypto_error)?;
    let aad = entry_binding(PROTECTED_DEK_CONTEXT, vault_id, entry_id);
    open_key(&kek, wrapped_dek, &aad).map_err(map_crypto_error)
}

/// Encodes and seals the current entry secret under its independent DEK.
pub fn seal_current_entry_secret_v1<R>(
    entry_dek: &SecretKey,
    vault_id: VaultId,
    entry_id: EntryId,
    secret: &EntrySecretV1,
    random: &mut R,
) -> Result<AeadBlob, EntryCryptographicError>
where
    R: CryptographicRandomSource,
{
    let encoded =
        encode_entry_secret_v1(secret).map_err(EntryCryptographicError::InvalidEntrySecret)?;
    let aad = entry_binding(CURRENT_SECRET_CONTEXT, vault_id, entry_id);
    seal_with_random_nonce(entry_dek, &encoded, &aad, random).map_err(map_crypto_error)
}

/// Authenticates, opens, and strictly decodes the current entry secret.
pub fn open_current_entry_secret_v1(
    entry_dek: &SecretKey,
    vault_id: VaultId,
    entry_id: EntryId,
    secret_blob: &AeadBlob,
) -> Result<EntrySecretV1, EntryCryptographicError> {
    let aad = entry_binding(CURRENT_SECRET_CONTEXT, vault_id, entry_id);
    let encoded = open(entry_dek, secret_blob, &aad).map_err(map_crypto_error)?;
    decode_entry_secret_v1(&encoded).map_err(EntryCryptographicError::InvalidEntrySecret)
}

/// Encodes a previous entry secret and seals it in the history-specific domain.
#[allow(clippy::too_many_arguments)]
pub fn seal_history_entry_secret_v1<R>(
    entry_dek: &SecretKey,
    vault_id: VaultId,
    entry_id: EntryId,
    history_id: HistoryId,
    created_at_unix_millis: u64,
    reason: HistoryReasonV1,
    previous_secret: &EntrySecretV1,
    random: &mut R,
) -> Result<EncryptedHistoryV1, EntryCryptographicError>
where
    R: CryptographicRandomSource,
{
    if previous_secret.pending_password().is_some() {
        return Err(EntryCryptographicError::PendingPasswordNotAllowedInHistory);
    }
    let encoded = encode_entry_secret_v1(previous_secret)
        .map_err(EntryCryptographicError::InvalidEntrySecret)?;
    let aad = history_binding(
        vault_id,
        entry_id,
        history_id,
        created_at_unix_millis,
        reason,
    );
    let blob =
        seal_with_random_nonce(entry_dek, &encoded, &aad, random).map_err(map_crypto_error)?;
    EncryptedHistoryV1::new(history_id, created_at_unix_millis, reason, blob)
        .map_err(EntryCryptographicError::InvalidHistory)
}

/// Authenticates and opens one history snapshot under the owning entry DEK.
pub fn open_history_entry_secret_v1(
    entry_dek: &SecretKey,
    vault_id: VaultId,
    entry_id: EntryId,
    snapshot: &EncryptedHistoryV1,
) -> Result<EntrySecretV1, EntryCryptographicError> {
    let aad = history_binding(
        vault_id,
        entry_id,
        snapshot.history_id(),
        snapshot.created_at_unix_millis(),
        snapshot.reason(),
    );
    let encoded = open(entry_dek, snapshot.secret_blob(), &aad).map_err(map_crypto_error)?;
    decode_entry_secret_v1(&encoded).map_err(EntryCryptographicError::InvalidEntrySecret)
}

fn entry_binding(context: &[u8], vault_id: VaultId, entry_id: EntryId) -> Vec<u8> {
    let mut aad = Vec::with_capacity(context.len() + 32);
    aad.extend_from_slice(context);
    aad.extend_from_slice(&vault_id.into_bytes());
    aad.extend_from_slice(&entry_id.into_bytes());
    aad
}

fn history_binding(
    vault_id: VaultId,
    entry_id: EntryId,
    history_id: HistoryId,
    created_at_unix_millis: u64,
    reason: HistoryReasonV1,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(HISTORY_SECRET_CONTEXT.len() + 57);
    aad.extend_from_slice(HISTORY_SECRET_CONTEXT);
    aad.extend_from_slice(&vault_id.into_bytes());
    aad.extend_from_slice(&entry_id.into_bytes());
    aad.extend_from_slice(&history_id.into_bytes());
    aad.extend_from_slice(&created_at_unix_millis.to_be_bytes());
    aad.push(reason as u8);
    aad
}

fn map_crypto_error(error: CryptoError) -> EntryCryptographicError {
    match error {
        CryptoError::RandomSourceFailed => EntryCryptographicError::RandomSourceFailed,
        _ => EntryCryptographicError::CryptographicFailure,
    }
}

#[cfg(test)]
mod tests {
    use mmp_crypto::{SecretBytes, SecretKey};
    use mmp_domain::{
        CryptographicRandomError, CryptographicRandomSource, EntryId, HistoryId, VaultId,
    };

    use super::{
        EntryCryptographicError, open_current_entry_secret_v1, open_history_entry_secret_v1,
        open_protected_entry_dek_v1, open_standard_entry_dek_v1, seal_current_entry_secret_v1,
        seal_history_entry_secret_v1, wrap_protected_entry_dek_v1, wrap_standard_entry_dek_v1,
    };
    use crate::{EntrySecretV1, HistoryReasonV1};

    struct SyntheticRandom(u8);

    impl CryptographicRandomSource for SyntheticRandom {
        fn fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), CryptographicRandomError> {
            destination.fill(self.0);
            self.0 = self.0.wrapping_add(1);
            Ok(())
        }
    }

    fn secret(value: &str) -> EntrySecretV1 {
        EntrySecretV1::new(SecretBytes::from_utf8(value.to_owned()), None)
            .unwrap_or_else(|error| panic!("entry secret fixture invalid: {error:?}"))
    }

    #[test]
    fn standard_and_protected_dek_wraps_are_domain_and_identity_bound() {
        let root = SecretKey::from_bytes([0x11; 32]);
        let secondary = SecretKey::from_bytes([0x22; 32]);
        let wrong_secondary = SecretKey::from_bytes([0x23; 32]);
        let dek = SecretKey::from_bytes([0x33; 32]);
        let vault_id = VaultId::from_u128(5);
        let entry_id = EntryId::from_u128(7);
        let mut random = SyntheticRandom(0x41);

        let standard = wrap_standard_entry_dek_v1(&root, vault_id, entry_id, &dek, &mut random)
            .unwrap_or_else(|error| panic!("standard wrap failed: {error:?}"));
        let opened_standard = open_standard_entry_dek_v1(&root, vault_id, entry_id, &standard)
            .unwrap_or_else(|error| panic!("standard open failed: {error:?}"));
        assert_eq!(opened_standard.expose_secret(), dek.expose_secret());
        assert_eq!(
            open_standard_entry_dek_v1(&root, VaultId::from_u128(6), entry_id, &standard)
                .map(|_| ()),
            Err(EntryCryptographicError::CryptographicFailure)
        );

        let protected =
            wrap_protected_entry_dek_v1(&root, &secondary, vault_id, entry_id, &dek, &mut random)
                .unwrap_or_else(|error| panic!("protected wrap failed: {error:?}"));
        let opened_protected =
            open_protected_entry_dek_v1(&root, &secondary, vault_id, entry_id, &protected)
                .unwrap_or_else(|error| panic!("protected open failed: {error:?}"));
        assert_eq!(opened_protected.expose_secret(), dek.expose_secret());
        assert_eq!(
            open_protected_entry_dek_v1(&root, &wrong_secondary, vault_id, entry_id, &protected,)
                .map(|_| ()),
            Err(EntryCryptographicError::CryptographicFailure)
        );
        assert_eq!(
            open_standard_entry_dek_v1(&root, vault_id, entry_id, &protected).map(|_| ()),
            Err(EntryCryptographicError::CryptographicFailure)
        );
    }

    #[test]
    fn current_and_history_secrets_cannot_be_swapped_or_moved_between_entries() {
        let dek = SecretKey::from_bytes([0x33; 32]);
        let vault_id = VaultId::from_u128(5);
        let entry_id = EntryId::from_u128(7);
        let current_secret = secret("current public synthetic password");
        let previous_secret = secret("previous public synthetic password");
        let mut random = SyntheticRandom(0x51);

        let current_blob =
            seal_current_entry_secret_v1(&dek, vault_id, entry_id, &current_secret, &mut random)
                .unwrap_or_else(|error| panic!("current secret seal failed: {error:?}"));
        let opened_current = open_current_entry_secret_v1(&dek, vault_id, entry_id, &current_blob)
            .unwrap_or_else(|error| panic!("current secret open failed: {error:?}"));
        assert_eq!(
            opened_current.password().expose_secret(),
            current_secret.password().expose_secret()
        );
        assert!(matches!(
            open_current_entry_secret_v1(&dek, vault_id, EntryId::from_u128(8), &current_blob),
            Err(EntryCryptographicError::CryptographicFailure)
        ));

        let history = seal_history_entry_secret_v1(
            &dek,
            vault_id,
            entry_id,
            HistoryId::from_u128(9),
            1_700_000_000_009,
            HistoryReasonV1::ManualChange,
            &previous_secret,
            &mut random,
        )
        .unwrap_or_else(|error| panic!("history secret seal failed: {error:?}"));
        let opened_history = open_history_entry_secret_v1(&dek, vault_id, entry_id, &history)
            .unwrap_or_else(|error| panic!("history secret open failed: {error:?}"));
        assert_eq!(
            opened_history.password().expose_secret(),
            previous_secret.password().expose_secret()
        );
        assert!(matches!(
            open_current_entry_secret_v1(&dek, vault_id, entry_id, history.secret_blob()),
            Err(EntryCryptographicError::CryptographicFailure)
        ));

        let pending = EntrySecretV1::new(
            SecretBytes::from_utf8("confirmed synthetic".to_owned()),
            Some(SecretBytes::from_utf8("pending synthetic".to_owned())),
        )
        .unwrap_or_else(|error| panic!("pending fixture invalid: {error:?}"));
        assert!(matches!(
            seal_history_entry_secret_v1(
                &dek,
                vault_id,
                entry_id,
                HistoryId::from_u128(10),
                1_700_000_000_010,
                HistoryReasonV1::ManualChange,
                &pending,
                &mut random,
            ),
            Err(EntryCryptographicError::PendingPasswordNotAllowedInHistory)
        ));
    }
}
