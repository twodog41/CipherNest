//! Public, deterministic, entirely synthetic cryptographic test vectors.
//!
//! Values in this crate are deliberately published and must never be used as real credentials,
//! keys, salts, nonces, or randomness.

#![forbid(unsafe_code)]

use mmp_crypto::{KDF_MIN_ITERATIONS, KDF_MIN_MEMORY_KIB, KdfParameters, SecretBytes};
use mmp_domain::{CryptographicRandomError, CryptographicRandomSource};
use mmp_vault::create_vault_v1;

/// Public fake password used by the v1 container vector.
pub const SYNTHETIC_MASTER_PASSWORD: &str = "correct horse battery staple — synthetic";
/// Public fake payload used by the v1 container vector.
pub const SYNTHETIC_PAYLOAD: &str = "{\"schema\":1,\"entries\":[]}";
/// Salt filled with `0x11` by the documented deterministic source call sequence.
pub const SYNTHETIC_KDF_SALT: [u8; 16] = [0x11; 16];
/// Frozen Argon2id output for the public fake master password and salt.
pub const SYNTHETIC_MASTER_KEY_HEX: &str =
    "25b1635f66c1fa952338654c6541505e2f39d6a2de89c78a812de30e0eb68e5a";
/// Frozen complete v1 container produced by [`generate_v1_container_vector`].
pub const SYNTHETIC_V1_CONTAINER_HEX: &str = "4d4d505641554c540001000000ad1010101010101010101010101010101000000000000000010100004c0000000002000000011111111111111111111111111111111101131313131313131313131313131313131313131313131313b42fbb37a80268cb06a2b60aed382e8bcb30473b6efcc77ebe3ddb365e35ac1d31aa6a68b4090e7c6e880ddc538f2718011414141414141414141414141414141414141414141414140000000000000019b5282972362bdd9883d94b3ed1af11565c10144c087e77f36c68cf1b4e83a91e6c1c64571141577034";
/// Frozen Argon2id result for the public fake secondary password and `0x44` salt.
pub const SYNTHETIC_SECONDARY_KEY_HEX: &str =
    "0ba834f59f9b04b248cfceb10358f1daa0203919e1cf8f3f3316bb822536c958";
/// Frozen protected-entry KEK derived from root key `0x22…22` and the secondary key.
pub const SYNTHETIC_PROTECTED_KEK_HEX: &str =
    "201035b4a5db03675eaa2428e2a8f9833c66c96a785393fe0db3c2cf493af594";
/// Frozen public nonce for the protected-entry DEK wrapping vector.
pub const SYNTHETIC_PROTECTED_NONCE_HEX: &str = "555555555555555555555555555555555555555555555555";
/// Frozen wrapped ciphertext of the public fake DEK `0x33…33`.
pub const SYNTHETIC_PROTECTED_CIPHERTEXT_HEX: &str =
    "fbabd104c22004d3c3eed09fec199fd10c1f93405057e6898cb2b94d4391a0d4";
/// Frozen Poly1305 tag for the protected-entry DEK wrapping vector.
pub const SYNTHETIC_PROTECTED_TAG_HEX: &str = "8231dc38c6f7767fea153983c59102ff";

/// Deterministic source for published fixtures only.
///
/// Each call fills its destination with the current byte and then increments that byte. Production
/// code must use the Windows CNG implementation instead.
#[derive(Debug)]
pub struct SyntheticVectorRandom(u8);

impl SyntheticVectorRandom {
    /// Replays the v1 vector sequence beginning at `0x10`.
    #[must_use]
    pub const fn v1() -> Self {
        Self(0x10)
    }
}

impl CryptographicRandomSource for SyntheticVectorRandom {
    fn fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), CryptographicRandomError> {
        destination.fill(self.0);
        self.0 = self.0.wrapping_add(1);
        Ok(())
    }
}

/// KDF descriptor used only to keep public vectors reasonably quick to verify.
#[must_use]
pub fn vector_kdf_parameters() -> KdfParameters {
    KdfParameters::new(KDF_MIN_MEMORY_KIB, KDF_MIN_ITERATIONS, 1)
        .unwrap_or_else(|error| panic!("hard-coded vector KDF parameters are invalid: {error:?}"))
}

/// Recomputes the deterministic v1 container fixture.
#[must_use]
pub fn generate_v1_container_vector() -> Vec<u8> {
    let password = SecretBytes::from_utf8(SYNTHETIC_MASTER_PASSWORD.to_owned());
    let payload = SecretBytes::from_utf8(SYNTHETIC_PAYLOAD.to_owned());
    let mut random = SyntheticVectorRandom::v1();
    create_vault_v1(&password, &payload, vector_kdf_parameters(), &mut random)
        .unwrap_or_else(|error| panic!("synthetic vector generation failed: {error:?}"))
}

/// Encodes bytes with the lowercase hex convention used by the vector document.
#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(DIGITS[(byte >> 4) as usize] as char);
        encoded.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    encoded
}

#[cfg(test)]
mod tests {
    use mmp_crypto::{
        SecretBytes, SecretKey, derive_master_password_key, derive_protected_entry_kek,
        derive_secondary_password_key, seal_key_with_random_nonce,
    };
    use mmp_domain::EntryId;
    use mmp_vault::open_vault_v1;

    use super::{
        SYNTHETIC_KDF_SALT, SYNTHETIC_MASTER_KEY_HEX, SYNTHETIC_MASTER_PASSWORD, SYNTHETIC_PAYLOAD,
        SYNTHETIC_PROTECTED_CIPHERTEXT_HEX, SYNTHETIC_PROTECTED_KEK_HEX,
        SYNTHETIC_PROTECTED_NONCE_HEX, SYNTHETIC_PROTECTED_TAG_HEX, SYNTHETIC_SECONDARY_KEY_HEX,
        SYNTHETIC_V1_CONTAINER_HEX, encode_hex, generate_v1_container_vector,
        vector_kdf_parameters,
    };

    #[test]
    fn frozen_master_key_and_container_vectors_match() {
        let password = SecretBytes::from_utf8(SYNTHETIC_MASTER_PASSWORD.to_owned());
        let master_key =
            derive_master_password_key(&password, &SYNTHETIC_KDF_SALT, vector_kdf_parameters())
                .unwrap_or_else(|error| panic!("synthetic master KDF failed: {error:?}"));
        assert_eq!(
            encode_hex(master_key.expose_secret()),
            SYNTHETIC_MASTER_KEY_HEX
        );
        assert_eq!(
            encode_hex(&generate_v1_container_vector()),
            SYNTHETIC_V1_CONTAINER_HEX
        );

        let frozen = decode_hex(SYNTHETIC_V1_CONTAINER_HEX);
        let opened = open_vault_v1(&frozen, &password)
            .unwrap_or_else(|error| panic!("frozen vector failed to open: {error:?}"));
        assert_eq!(
            opened.payload().expose_secret(),
            SYNTHETIC_PAYLOAD.as_bytes()
        );
    }

    #[test]
    fn frozen_protected_entry_vector_matches() {
        let secondary_password = SecretBytes::from_utf8("synthetic secondary password".to_owned());
        let secondary_key = derive_secondary_password_key(
            &secondary_password,
            &[0x44; 16],
            vector_kdf_parameters(),
        )
        .unwrap_or_else(|error| panic!("secondary KDF failed: {error:?}"));
        let root = SecretKey::from_bytes([0x22; 32]);
        let kek = derive_protected_entry_kek(&root, &secondary_key, EntryId::from_u128(91))
            .unwrap_or_else(|error| panic!("protected KEK failed: {error:?}"));
        let dek = SecretKey::from_bytes([0x33; 32]);
        let mut random = super::SyntheticVectorRandom(0x55);
        let wrapped = seal_key_with_random_nonce(
            &kek,
            &dek,
            b"synthetic protected entry binding",
            &mut random,
        )
        .unwrap_or_else(|error| panic!("protected DEK wrapping failed: {error:?}"));

        assert_eq!(
            encode_hex(secondary_key.expose_secret()),
            SYNTHETIC_SECONDARY_KEY_HEX
        );
        assert_eq!(encode_hex(kek.expose_secret()), SYNTHETIC_PROTECTED_KEK_HEX);
        assert_eq!(encode_hex(wrapped.nonce()), SYNTHETIC_PROTECTED_NONCE_HEX);
        assert_eq!(
            encode_hex(wrapped.ciphertext()),
            SYNTHETIC_PROTECTED_CIPHERTEXT_HEX
        );
        assert_eq!(encode_hex(wrapped.tag()), SYNTHETIC_PROTECTED_TAG_HEX);
    }

    fn decode_hex(hex: &str) -> Vec<u8> {
        let (pairs, remainder) = hex.as_bytes().as_chunks::<2>();
        assert!(remainder.is_empty());
        pairs
            .iter()
            .map(|pair| (nibble(pair[0]) << 4) | nibble(pair[1]))
            .collect()
    }

    fn nibble(byte: u8) -> u8 {
        match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            _ => panic!("non-hex byte in frozen vector"),
        }
    }
}
