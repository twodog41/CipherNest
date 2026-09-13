use core::fmt;

use mmp_crypto::AeadBlob;
use mmp_domain::HistoryId;

/// Maximum encrypted history snapshots retained for one entry in payload v1.
pub const MAX_HISTORY_COUNT: usize = 256;
/// Maximum ciphertext length of one previous entry-secret payload.
pub const MAX_HISTORY_CIPHERTEXT_LENGTH: usize = 1_024 * 1_024;

/// Password-history reason encoded as a closed whitelist.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum HistoryReasonV1 {
    /// The user manually replaced the current password.
    ManualChange = 1,
    /// A generated password replaced the current password.
    GeneratedReplacement = 2,
    /// An import operation replaced the current password.
    ImportReplacement = 3,
    /// A previous encrypted snapshot was restored as current.
    HistoryRestore = 4,
}

impl HistoryReasonV1 {
    pub(crate) fn from_byte(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::ManualChange),
            2 => Some(Self::GeneratedReplacement),
            3 => Some(Self::ImportReplacement),
            4 => Some(Self::HistoryRestore),
            _ => None,
        }
    }
}

/// Validation failure for one encrypted password-history envelope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HistoryFormatError {
    /// The history snapshot uses the reserved all-zero identifier.
    InvalidHistoryId,
    /// Timestamp zero is not a valid persisted history time.
    InvalidTimestamp,
    /// The encrypted previous secret exceeds its resource ceiling.
    CiphertextTooLarge,
}

/// One previous entry-secret payload encrypted under the owning entry's DEK.
pub struct EncryptedHistoryV1 {
    history_id: HistoryId,
    created_at_unix_millis: u64,
    reason: HistoryReasonV1,
    secret_blob: AeadBlob,
}

impl EncryptedHistoryV1 {
    /// Creates a bounded encrypted history envelope.
    pub fn new(
        history_id: HistoryId,
        created_at_unix_millis: u64,
        reason: HistoryReasonV1,
        secret_blob: AeadBlob,
    ) -> Result<Self, HistoryFormatError> {
        if history_id.is_zero() {
            return Err(HistoryFormatError::InvalidHistoryId);
        }
        if created_at_unix_millis == 0 {
            return Err(HistoryFormatError::InvalidTimestamp);
        }
        if secret_blob.ciphertext().len() > MAX_HISTORY_CIPHERTEXT_LENGTH {
            return Err(HistoryFormatError::CiphertextTooLarge);
        }
        Ok(Self {
            history_id,
            created_at_unix_millis,
            reason,
            secret_blob,
        })
    }

    /// Opaque snapshot identity.
    #[must_use]
    pub const fn history_id(&self) -> HistoryId {
        self.history_id
    }

    /// Snapshot creation time as Unix epoch milliseconds.
    #[must_use]
    pub const fn created_at_unix_millis(&self) -> u64 {
        self.created_at_unix_millis
    }

    /// Closed reason value; it never contains a password.
    #[must_use]
    pub const fn reason(&self) -> HistoryReasonV1 {
        self.reason
    }

    /// Previous canonical entry-secret plaintext encrypted under the entry DEK.
    #[must_use]
    pub const fn secret_blob(&self) -> &AeadBlob {
        &self.secret_blob
    }
}

impl fmt::Debug for EncryptedHistoryV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EncryptedHistoryV1")
            .field("history_id", &"[REDACTED]")
            .field("created_at_unix_millis", &self.created_at_unix_millis)
            .field("reason", &self.reason)
            .field("secret_blob", &"[REDACTED]")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use mmp_crypto::AeadBlob;
    use mmp_domain::HistoryId;

    use super::{
        EncryptedHistoryV1, HistoryFormatError, HistoryReasonV1, MAX_HISTORY_CIPHERTEXT_LENGTH,
    };

    #[test]
    fn rejects_reserved_identity_time_and_oversized_ciphertext() {
        let blob = || AeadBlob::from_parts([1; 24], vec![2; 8], [3; 16]);
        assert!(matches!(
            EncryptedHistoryV1::new(
                HistoryId::from_u128(0),
                1,
                HistoryReasonV1::ManualChange,
                blob()
            ),
            Err(HistoryFormatError::InvalidHistoryId)
        ));
        assert!(matches!(
            EncryptedHistoryV1::new(
                HistoryId::from_u128(1),
                0,
                HistoryReasonV1::ManualChange,
                blob()
            ),
            Err(HistoryFormatError::InvalidTimestamp)
        ));
        assert!(matches!(
            EncryptedHistoryV1::new(
                HistoryId::from_u128(1),
                1,
                HistoryReasonV1::ManualChange,
                AeadBlob::from_parts([1; 24], vec![2; MAX_HISTORY_CIPHERTEXT_LENGTH + 1], [3; 16])
            ),
            Err(HistoryFormatError::CiphertextTooLarge)
        ));
    }
}
