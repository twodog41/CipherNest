use core::fmt;

use mmp_crypto::SecretBytes;

/// Signature of the first canonical entry-secret plaintext encoding.
pub const ENTRY_SECRET_MAGIC: [u8; 8] = *b"MMPSECR1";
/// Version of the canonical entry-secret plaintext encoding.
pub const ENTRY_SECRET_SCHEMA_VERSION: u16 = 1;
/// Maximum UTF-8 byte length of a current or pending text password.
pub const MAX_TEXT_PASSWORD_LENGTH: usize = 64 * 1024;

const ABSENT: u8 = 0;
const PRESENT: u8 = 1;

/// Strict validation or parsing failure for an entry-secret plaintext.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntrySecretFormatError {
    /// The input ends before a fixed-width or declared-length field.
    Truncated,
    /// The entry-secret signature is invalid.
    InvalidMagic,
    /// The entry-secret schema version is unsupported.
    UnsupportedSchemaVersion,
    /// A password exceeds the v1 resource ceiling.
    PasswordTooLong,
    /// A password is not valid UTF-8 text.
    InvalidUtf8,
    /// The pending-password presence discriminator is unknown.
    InvalidPresenceFlag,
    /// Bytes remain after the canonical structure.
    LengthMismatch,
}

/// Current and optionally pending text passwords before entry-level encryption.
///
/// This type never implements cloning, equality, display, or serialization. Both fields are owned
/// zeroizing secret containers, and debug output is always redacted.
pub struct EntrySecretV1 {
    password: SecretBytes,
    pending_password: Option<SecretBytes>,
}

impl EntrySecretV1 {
    /// Creates a validated text-only entry secret.
    pub fn new(
        password: SecretBytes,
        pending_password: Option<SecretBytes>,
    ) -> Result<Self, EntrySecretFormatError> {
        validate_password(&password)?;
        if let Some(pending) = &pending_password {
            validate_password(pending)?;
        }
        Ok(Self {
            password,
            pending_password,
        })
    }

    /// Current password bytes. The bytes are guaranteed to be valid UTF-8 but are not normalized.
    #[must_use]
    pub const fn password(&self) -> &SecretBytes {
        &self.password
    }

    /// Pending replacement awaiting confirmation, if present.
    #[must_use]
    pub const fn pending_password(&self) -> Option<&SecretBytes> {
        self.pending_password.as_ref()
    }

    /// Consumes the current secret and discards any unconfirmed replacement without copying the
    /// confirmed password. This is the only form eligible for a history snapshot.
    #[must_use]
    pub fn into_confirmed(mut self) -> Self {
        self.pending_password = None;
        self
    }
}

impl fmt::Debug for EntrySecretV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EntrySecretV1")
            .field("password", &"[REDACTED]")
            .field(
                "pending_password",
                &self.pending_password.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Encodes an entry secret into a zeroizing plaintext buffer ready for entry-level AEAD.
pub fn encode_entry_secret_v1(
    secret: &EntrySecretV1,
) -> Result<SecretBytes, EntrySecretFormatError> {
    let password_length = checked_u32_length(secret.password.expose_secret().len())?;
    let pending_length = secret
        .pending_password
        .as_ref()
        .map(|pending| checked_u32_length(pending.expose_secret().len()))
        .transpose()?;
    let pending_encoded_length = pending_length
        .map(|length| 4_usize + length as usize)
        .unwrap_or(0);
    let capacity = 8_usize
        .checked_add(2)
        .and_then(|length| length.checked_add(4))
        .and_then(|length| length.checked_add(password_length as usize))
        .and_then(|length| length.checked_add(1))
        .and_then(|length| length.checked_add(pending_encoded_length))
        .ok_or(EntrySecretFormatError::PasswordTooLong)?;

    let mut encoded = Vec::with_capacity(capacity);
    encoded.extend_from_slice(&ENTRY_SECRET_MAGIC);
    encoded.extend_from_slice(&ENTRY_SECRET_SCHEMA_VERSION.to_be_bytes());
    encoded.extend_from_slice(&password_length.to_be_bytes());
    encoded.extend_from_slice(secret.password.expose_secret());
    match (&secret.pending_password, pending_length) {
        (None, None) => encoded.push(ABSENT),
        (Some(pending), Some(length)) => {
            encoded.push(PRESENT);
            encoded.extend_from_slice(&length.to_be_bytes());
            encoded.extend_from_slice(pending.expose_secret());
        }
        _ => return Err(EntrySecretFormatError::LengthMismatch),
    }
    debug_assert_eq!(encoded.len(), capacity);
    Ok(SecretBytes::new(encoded))
}

/// Strictly decodes a zeroizing entry-secret plaintext buffer.
pub fn decode_entry_secret_v1(
    encoded: &SecretBytes,
) -> Result<EntrySecretV1, EntrySecretFormatError> {
    let mut reader = SecretReader::new(encoded.expose_secret());
    if reader.take::<8>()? != ENTRY_SECRET_MAGIC {
        return Err(EntrySecretFormatError::InvalidMagic);
    }
    if reader.u16()? != ENTRY_SECRET_SCHEMA_VERSION {
        return Err(EntrySecretFormatError::UnsupportedSchemaVersion);
    }
    let password = SecretBytes::new(reader.password_bytes()?.to_vec());
    let pending_password = match reader.u8()? {
        ABSENT => None,
        PRESENT => Some(SecretBytes::new(reader.password_bytes()?.to_vec())),
        _ => return Err(EntrySecretFormatError::InvalidPresenceFlag),
    };
    if !reader.is_finished() {
        return Err(EntrySecretFormatError::LengthMismatch);
    }
    EntrySecretV1::new(password, pending_password)
}

fn validate_password(password: &SecretBytes) -> Result<(), EntrySecretFormatError> {
    let bytes = password.expose_secret();
    if bytes.len() > MAX_TEXT_PASSWORD_LENGTH {
        return Err(EntrySecretFormatError::PasswordTooLong);
    }
    core::str::from_utf8(bytes).map_err(|_| EntrySecretFormatError::InvalidUtf8)?;
    Ok(())
}

fn checked_u32_length(length: usize) -> Result<u32, EntrySecretFormatError> {
    if length > MAX_TEXT_PASSWORD_LENGTH {
        return Err(EntrySecretFormatError::PasswordTooLong);
    }
    u32::try_from(length).map_err(|_| EntrySecretFormatError::PasswordTooLong)
}

struct SecretReader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> SecretReader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn take<const LENGTH: usize>(&mut self) -> Result<[u8; LENGTH], EntrySecretFormatError> {
        self.bytes(LENGTH)?
            .try_into()
            .map_err(|_| EntrySecretFormatError::Truncated)
    }

    fn bytes(&mut self, length: usize) -> Result<&'a [u8], EntrySecretFormatError> {
        let end = self
            .offset
            .checked_add(length)
            .ok_or(EntrySecretFormatError::Truncated)?;
        let value = self
            .bytes
            .get(self.offset..end)
            .ok_or(EntrySecretFormatError::Truncated)?;
        self.offset = end;
        Ok(value)
    }

    fn u8(&mut self) -> Result<u8, EntrySecretFormatError> {
        Ok(self.take::<1>()?[0])
    }

    fn u16(&mut self) -> Result<u16, EntrySecretFormatError> {
        Ok(u16::from_be_bytes(self.take()?))
    }

    fn u32(&mut self) -> Result<u32, EntrySecretFormatError> {
        Ok(u32::from_be_bytes(self.take()?))
    }

    fn password_bytes(&mut self) -> Result<&'a [u8], EntrySecretFormatError> {
        let length =
            usize::try_from(self.u32()?).map_err(|_| EntrySecretFormatError::PasswordTooLong)?;
        if length > MAX_TEXT_PASSWORD_LENGTH {
            return Err(EntrySecretFormatError::PasswordTooLong);
        }
        let bytes = self.bytes(length)?;
        core::str::from_utf8(bytes).map_err(|_| EntrySecretFormatError::InvalidUtf8)?;
        Ok(bytes)
    }

    const fn is_finished(&self) -> bool {
        self.offset == self.bytes.len()
    }
}

#[cfg(test)]
mod tests {
    use mmp_crypto::SecretBytes;

    use super::{
        ENTRY_SECRET_MAGIC, EntrySecretFormatError, EntrySecretV1, MAX_TEXT_PASSWORD_LENGTH,
        decode_entry_secret_v1, encode_entry_secret_v1,
    };

    #[test]
    fn unicode_current_and_pending_passwords_round_trip_in_zeroizing_buffers() {
        let secret = EntrySecretV1::new(
            SecretBytes::from_utf8("虚构密码🔐\0text".to_owned()),
            Some(SecretBytes::from_utf8("待确认的虚构密码".to_owned())),
        )
        .unwrap_or_else(|error| panic!("entry secret fixture invalid: {error:?}"));
        let encoded = encode_entry_secret_v1(&secret)
            .unwrap_or_else(|error| panic!("entry secret encoding failed: {error:?}"));
        let decoded = decode_entry_secret_v1(&encoded)
            .unwrap_or_else(|error| panic!("entry secret decoding failed: {error:?}"));

        assert_eq!(&encoded.expose_secret()[..8], &ENTRY_SECRET_MAGIC);
        assert_eq!(
            decoded.password().expose_secret(),
            secret.password().expose_secret()
        );
        assert_eq!(
            decoded.pending_password().map(SecretBytes::expose_secret),
            secret.pending_password().map(SecretBytes::expose_secret)
        );
        assert!(!format!("{decoded:?}").contains("虚构密码"));
    }

    #[test]
    fn parser_rejects_invalid_utf8_unknown_flags_and_trailing_bytes() {
        let secret = EntrySecretV1::new(SecretBytes::from_utf8("fixture".to_owned()), None)
            .unwrap_or_else(|error| panic!("entry secret fixture invalid: {error:?}"));
        let encoded = encode_entry_secret_v1(&secret)
            .unwrap_or_else(|error| panic!("entry secret encoding failed: {error:?}"));

        let mut invalid_utf8 = encoded.expose_secret().to_vec();
        invalid_utf8[14] = 0xff;
        assert_eq!(
            decode_entry_secret_v1(&SecretBytes::new(invalid_utf8)).map(|_| ()),
            Err(EntrySecretFormatError::InvalidUtf8)
        );

        let mut invalid_flag = encoded.expose_secret().to_vec();
        let flag_offset = 8 + 2 + 4 + "fixture".len();
        invalid_flag[flag_offset] = 7;
        assert_eq!(
            decode_entry_secret_v1(&SecretBytes::new(invalid_flag)).map(|_| ()),
            Err(EntrySecretFormatError::InvalidPresenceFlag)
        );

        let mut trailing = encoded.expose_secret().to_vec();
        trailing.push(0);
        assert_eq!(
            decode_entry_secret_v1(&SecretBytes::new(trailing)).map(|_| ()),
            Err(EntrySecretFormatError::LengthMismatch)
        );
    }

    #[test]
    fn constructor_rejects_non_text_and_oversized_passwords() {
        assert_eq!(
            EntrySecretV1::new(SecretBytes::new(vec![0xff]), None).map(|_| ()),
            Err(EntrySecretFormatError::InvalidUtf8)
        );
        assert_eq!(
            EntrySecretV1::new(
                SecretBytes::new(vec![b'x'; MAX_TEXT_PASSWORD_LENGTH + 1]),
                None
            )
            .map(|_| ()),
            Err(EntrySecretFormatError::PasswordTooLong)
        );
    }
}
