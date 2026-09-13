//! Cryptographic prototype boundary for CipherNest.
//!
//! This crate composes reviewed primitives; it does not define the final vault serializer or make
//! a production-readiness claim. Password bytes are processed exactly as supplied (UTF-8 policy
//! and normalization remain a versioned format decision).

#![forbid(unsafe_code)]

mod aead;
mod kdf;
mod mac;
mod secret;

pub use aead::{
    AeadBlob, XCHACHA20_NONCE_LENGTH, XCHACHA20_TAG_LENGTH, open, open_key,
    seal_key_with_random_nonce, seal_with_random_nonce,
};
pub use kdf::{
    ARGON2_SALT_LENGTH, KDF_MAX_ITERATIONS, KDF_MAX_MEMORY_KIB, KDF_MAX_PARALLELISM,
    KDF_MIN_ITERATIONS, KDF_MIN_MEMORY_KIB, KDF_MIN_PARALLELISM, KdfParameterError, KdfParameters,
    derive_audit_key, derive_master_password_key, derive_metadata_key, derive_ordinary_entry_kek,
    derive_protected_entry_kek, derive_secondary_password_key,
};
pub use mac::{
    compute_audit_event_mac, compute_clipboard_content_mac, secret_keys_match, sha256_digest,
    verify_audit_event_mac, verify_clipboard_content_mac,
};
pub use secret::{KEY_LENGTH, SecretBytes, SecretKey, generate_secret_key};

/// Failure from the cryptographic composition layer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CryptoError {
    /// Argon2id rejected the input or could not complete.
    PasswordDerivationFailed,
    /// HKDF expansion failed.
    KeyDerivationFailed,
    /// The operating-system cryptographic random source failed.
    RandomSourceFailed,
    /// Associated data is mandatory for every encryption operation.
    EmptyAssociatedData,
    /// XChaCha20-Poly1305 encryption failed.
    EncryptionFailed,
    /// An authenticated plaintext did not contain an exact 256-bit key.
    InvalidKeyLength,
    /// Authentication failed; callers must not distinguish wrong credentials from tampering.
    AuthenticationFailed,
}
