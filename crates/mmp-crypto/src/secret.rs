use core::fmt;

use mmp_domain::CryptographicRandomSource;
use zeroize::Zeroize;

use crate::CryptoError;

/// Size of every symmetric key in this format generation.
pub const KEY_LENGTH: usize = 32;

/// Owned variable-length secret which redacts debug output and zeroizes its allocation on drop.
///
/// It does not implement `Clone`, `Display`, serialization, or equality. This reduces accidental
/// copies and prevents secrets from entering logs through ordinary formatting.
pub struct SecretBytes {
    bytes: Box<[u8]>,
}

impl SecretBytes {
    /// Takes ownership of an existing byte vector without intentionally cloning its contents.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self {
            bytes: bytes.into_boxed_slice(),
        }
    }

    /// Takes ownership of a UTF-8 string without applying Unicode normalization.
    #[must_use]
    pub fn from_utf8(value: String) -> Self {
        Self::new(value.into_bytes())
    }

    /// Explicitly exposes a borrowed view for a narrowly scoped cryptographic operation.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        &self.bytes
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretBytes([REDACTED])")
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.bytes.as_mut().zeroize();
    }
}

/// Owned 256-bit key which redacts debug output and zeroizes its heap allocation on drop.
///
/// The heap does not eliminate compiler temporaries, register residue, swap, crash-dump, or
/// privileged-process risks. It limits ordinary lifetime and accidental logging only.
pub struct SecretKey {
    bytes: Box<[u8; KEY_LENGTH]>,
}

impl SecretKey {
    pub(crate) fn zeroed() -> Self {
        Self {
            bytes: Box::new([0_u8; KEY_LENGTH]),
        }
    }

    /// Imports caller-owned key material and wipes the function's local input after copying.
    ///
    /// The caller remains responsible for any earlier copies of `bytes`.
    #[must_use]
    pub fn from_bytes(mut bytes: [u8; KEY_LENGTH]) -> Self {
        let mut secret = Self::zeroed();
        secret.bytes.copy_from_slice(&bytes);
        bytes.zeroize();
        secret
    }

    /// Explicitly exposes a borrowed key for a narrowly scoped cryptographic operation.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8; KEY_LENGTH] {
        &self.bytes
    }

    pub(crate) fn expose_secret_mut(&mut self) -> &mut [u8; KEY_LENGTH] {
        &mut self.bytes
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretKey([REDACTED])")
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.bytes.as_mut().zeroize();
    }
}

/// Generates a fresh 256-bit key directly into a zeroizing secret container.
pub fn generate_secret_key<R>(random: &mut R) -> Result<SecretKey, CryptoError>
where
    R: CryptographicRandomSource,
{
    let mut key = SecretKey::zeroed();
    random
        .fill_bytes(key.expose_secret_mut())
        .map_err(|_| CryptoError::RandomSourceFailed)?;
    if key.expose_secret().iter().all(|byte| *byte == 0) {
        return Err(CryptoError::RandomSourceFailed);
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use mmp_domain::{CryptographicRandomError, CryptographicRandomSource};

    use super::{SecretBytes, SecretKey, generate_secret_key};
    use crate::CryptoError;

    struct FailingRandom;
    struct ZeroRandom;

    impl CryptographicRandomSource for FailingRandom {
        fn fill_bytes(&mut self, _destination: &mut [u8]) -> Result<(), CryptographicRandomError> {
            Err(CryptographicRandomError::SourceUnavailable)
        }
    }

    impl CryptographicRandomSource for ZeroRandom {
        fn fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), CryptographicRandomError> {
            destination.fill(0);
            Ok(())
        }
    }

    #[test]
    fn debug_output_is_always_redacted() {
        let password = SecretBytes::from_utf8("public synthetic password".to_owned());
        let key = SecretKey::from_bytes([0x5a; 32]);

        assert_eq!(format!("{password:?}"), "SecretBytes([REDACTED])");
        assert_eq!(format!("{key:?}"), "SecretKey([REDACTED])");
    }

    #[test]
    fn random_failure_never_returns_partial_key() {
        assert!(matches!(
            generate_secret_key(&mut FailingRandom),
            Err(CryptoError::RandomSourceFailed)
        ));
        assert!(matches!(
            generate_secret_key(&mut ZeroRandom),
            Err(CryptoError::RandomSourceFailed)
        ));
    }
}
