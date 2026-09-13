use chacha20poly1305::{
    Key, KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use mmp_domain::CryptographicRandomSource;

use crate::{CryptoError, SecretBytes, SecretKey};

/// XChaCha20-Poly1305 nonce length in bytes.
pub const XCHACHA20_NONCE_LENGTH: usize = 24;
/// Poly1305 authentication-tag length in bytes.
pub const XCHACHA20_TAG_LENGTH: usize = 16;

/// Detached XChaCha20-Poly1305 result used by the future strict vault serializer.
#[derive(Debug, Eq, PartialEq)]
pub struct AeadBlob {
    nonce: [u8; XCHACHA20_NONCE_LENGTH],
    ciphertext: Vec<u8>,
    tag: [u8; XCHACHA20_TAG_LENGTH],
}

impl AeadBlob {
    /// Reconstructs a blob after a strict parser has validated lengths and allocation limits.
    #[must_use]
    pub fn from_parts(
        nonce: [u8; XCHACHA20_NONCE_LENGTH],
        ciphertext: Vec<u8>,
        tag: [u8; XCHACHA20_TAG_LENGTH],
    ) -> Self {
        Self {
            nonce,
            ciphertext,
            tag,
        }
    }

    /// Returns the public nonce.
    #[must_use]
    pub const fn nonce(&self) -> &[u8; XCHACHA20_NONCE_LENGTH] {
        &self.nonce
    }

    /// Returns authenticated ciphertext without its detached tag.
    #[must_use]
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    /// Returns the public authentication tag.
    #[must_use]
    pub const fn tag(&self) -> &[u8; XCHACHA20_TAG_LENGTH] {
        &self.tag
    }
}

/// Encrypts a secret with a fresh 192-bit nonce supplied by the injected OS CSPRNG.
pub fn seal_with_random_nonce<R>(
    key: &SecretKey,
    plaintext: &SecretBytes,
    associated_data: &[u8],
    random: &mut R,
) -> Result<AeadBlob, CryptoError>
where
    R: CryptographicRandomSource,
{
    if associated_data.is_empty() {
        return Err(CryptoError::EmptyAssociatedData);
    }
    let mut nonce = [0_u8; XCHACHA20_NONCE_LENGTH];
    random
        .fill_bytes(&mut nonce)
        .map_err(|_| CryptoError::RandomSourceFailed)?;
    seal_bytes_with_nonce(key, plaintext.expose_secret(), associated_data, nonce)
}

/// Wraps a 256-bit key with a fresh nonce without a variable-length plaintext copy.
pub fn seal_key_with_random_nonce<R>(
    wrapping_key: &SecretKey,
    key_to_wrap: &SecretKey,
    associated_data: &[u8],
    random: &mut R,
) -> Result<AeadBlob, CryptoError>
where
    R: CryptographicRandomSource,
{
    if associated_data.is_empty() {
        return Err(CryptoError::EmptyAssociatedData);
    }
    let mut nonce = [0_u8; XCHACHA20_NONCE_LENGTH];
    random
        .fill_bytes(&mut nonce)
        .map_err(|_| CryptoError::RandomSourceFailed)?;
    seal_bytes_with_nonce(
        wrapping_key,
        key_to_wrap.expose_secret(),
        associated_data,
        nonce,
    )
}

fn seal_bytes_with_nonce(
    key: &SecretKey,
    plaintext: &[u8],
    associated_data: &[u8],
    nonce: [u8; XCHACHA20_NONCE_LENGTH],
) -> Result<AeadBlob, CryptoError> {
    let key = <&Key>::try_from(key.expose_secret().as_slice())
        .map_err(|_| CryptoError::EncryptionFailed)?;
    let nonce_ref =
        <&XNonce>::try_from(nonce.as_slice()).map_err(|_| CryptoError::EncryptionFailed)?;
    let cipher = XChaCha20Poly1305::new(key);
    let mut combined = cipher
        .encrypt(
            nonce_ref,
            Payload {
                msg: plaintext,
                aad: associated_data,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;
    let tag_offset = combined
        .len()
        .checked_sub(XCHACHA20_TAG_LENGTH)
        .ok_or(CryptoError::EncryptionFailed)?;
    let tag_bytes = combined.split_off(tag_offset);
    let tag = tag_bytes
        .try_into()
        .map_err(|_| CryptoError::EncryptionFailed)?;
    Ok(AeadBlob {
        nonce,
        ciphertext: combined,
        tag,
    })
}

/// Authenticates and decrypts a blob, returning an owned zeroizing plaintext.
pub fn open(
    key: &SecretKey,
    blob: &AeadBlob,
    associated_data: &[u8],
) -> Result<SecretBytes, CryptoError> {
    if associated_data.is_empty() {
        return Err(CryptoError::EmptyAssociatedData);
    }
    let key = <&Key>::try_from(key.expose_secret().as_slice())
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    let nonce = <&XNonce>::try_from(blob.nonce.as_slice())
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    let cipher = XChaCha20Poly1305::new(key);
    let mut combined = Vec::with_capacity(blob.ciphertext.len() + XCHACHA20_TAG_LENGTH);
    combined.extend_from_slice(&blob.ciphertext);
    combined.extend_from_slice(&blob.tag);
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: &combined,
                aad: associated_data,
            },
        )
        .map(SecretBytes::new)
        .map_err(|_| CryptoError::AuthenticationFailed)
}

/// Authenticates and unwraps an exact 256-bit key.
pub fn open_key(
    wrapping_key: &SecretKey,
    blob: &AeadBlob,
    associated_data: &[u8],
) -> Result<SecretKey, CryptoError> {
    let plaintext = open(wrapping_key, blob, associated_data)?;
    let bytes: [u8; 32] = plaintext
        .expose_secret()
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyLength)?;
    Ok(SecretKey::from_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use mmp_domain::{CryptographicRandomError, CryptographicRandomSource};

    use super::{AeadBlob, open, seal_with_random_nonce};
    use crate::{CryptoError, SecretBytes, SecretKey};

    struct FixedRandom(u8);

    impl CryptographicRandomSource for FixedRandom {
        fn fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), CryptographicRandomError> {
            destination.fill(self.0);
            self.0 = self.0.wrapping_add(1);
            Ok(())
        }
    }

    #[test]
    fn round_trip_requires_matching_key_nonce_ciphertext_tag_and_aad() {
        let key = SecretKey::from_bytes([0x31; 32]);
        let wrong_key = SecretKey::from_bytes([0x32; 32]);
        let plaintext = SecretBytes::from_utf8("only synthetic test data".to_owned());
        let aad = b"entry-binding-v1";
        let mut random = FixedRandom(0x41);
        let blob = seal_with_random_nonce(&key, &plaintext, aad, &mut random)
            .unwrap_or_else(|error| panic!("encryption failed: {error:?}"));

        let opened =
            open(&key, &blob, aad).unwrap_or_else(|error| panic!("decryption failed: {error:?}"));
        assert_eq!(opened.expose_secret(), plaintext.expose_secret());
        assert!(matches!(
            open(&wrong_key, &blob, aad),
            Err(CryptoError::AuthenticationFailed)
        ));
        assert!(matches!(
            open(&key, &blob, b"different-binding"),
            Err(CryptoError::AuthenticationFailed)
        ));

        let mut tampered_ciphertext =
            AeadBlob::from_parts(*blob.nonce(), blob.ciphertext().to_vec(), *blob.tag());
        tampered_ciphertext.ciphertext[0] ^= 1;
        assert!(matches!(
            open(&key, &tampered_ciphertext, aad),
            Err(CryptoError::AuthenticationFailed)
        ));

        let mut tampered_tag = *blob.tag();
        tampered_tag[0] ^= 1;
        let tampered_tag =
            AeadBlob::from_parts(*blob.nonce(), blob.ciphertext().to_vec(), tampered_tag);
        assert!(matches!(
            open(&key, &tampered_tag, aad),
            Err(CryptoError::AuthenticationFailed)
        ));
    }

    #[test]
    fn refuses_unbound_encryption() {
        let key = SecretKey::from_bytes([0x31; 32]);
        let plaintext = SecretBytes::new(Vec::new());
        let mut random = FixedRandom(0x41);

        assert!(matches!(
            seal_with_random_nonce(&key, &plaintext, b"", &mut random),
            Err(CryptoError::EmptyAssociatedData)
        ));
    }
}
