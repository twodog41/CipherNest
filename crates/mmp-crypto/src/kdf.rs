use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use mmp_domain::{EntryId, VaultId};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{CryptoError, SecretBytes, SecretKey};

/// Exact Argon2 salt length used by format version 1.
pub const ARGON2_SALT_LENGTH: usize = 16;
/// Lowest accepted memory cost: 19 MiB, matching the current OWASP minimum profile.
pub const KDF_MIN_MEMORY_KIB: u32 = 19 * 1024;
/// Resource-exhaustion ceiling for an imported vault: 256 MiB.
pub const KDF_MAX_MEMORY_KIB: u32 = 256 * 1024;
/// Lowest accepted iteration count.
pub const KDF_MIN_ITERATIONS: u32 = 2;
/// Resource-exhaustion ceiling for an imported vault.
pub const KDF_MAX_ITERATIONS: u32 = 10;
/// Lowest accepted lane count.
pub const KDF_MIN_PARALLELISM: u32 = 1;
/// Highest accepted lane count.
pub const KDF_MAX_PARALLELISM: u32 = 16;

const METADATA_INFO: &[u8] = b"CipherNest vault metadata key v1";
const AUDIT_INFO: &[u8] = b"CipherNest audit key v1";
const ORDINARY_ENTRY_INFO: &[u8] = b"CipherNest ordinary entry KEK v1";
const PROTECTED_ENTRY_INFO: &[u8] = b"CipherNest protected entry KEK v1";

/// Reason a serialized KDF descriptor is rejected before allocating Argon2 memory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KdfParameterError {
    /// Memory was below the security floor.
    MemoryTooLow,
    /// Memory exceeded the parser resource ceiling.
    MemoryTooHigh,
    /// Iterations were below the security floor.
    IterationsTooLow,
    /// Iterations exceeded the parser resource ceiling.
    IterationsTooHigh,
    /// Parallelism was below the supported floor.
    ParallelismTooLow,
    /// Parallelism exceeded the parser resource ceiling.
    ParallelismTooHigh,
}

/// Validated Argon2id v1.3 parameters suitable for serialization in a vault header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KdfParameters {
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
}

impl KdfParameters {
    /// Validates parameters before an allocation or password derivation occurs.
    pub const fn new(
        memory_kib: u32,
        iterations: u32,
        parallelism: u32,
    ) -> Result<Self, KdfParameterError> {
        if memory_kib < KDF_MIN_MEMORY_KIB {
            return Err(KdfParameterError::MemoryTooLow);
        }
        if memory_kib > KDF_MAX_MEMORY_KIB {
            return Err(KdfParameterError::MemoryTooHigh);
        }
        if iterations < KDF_MIN_ITERATIONS {
            return Err(KdfParameterError::IterationsTooLow);
        }
        if iterations > KDF_MAX_ITERATIONS {
            return Err(KdfParameterError::IterationsTooHigh);
        }
        if parallelism < KDF_MIN_PARALLELISM {
            return Err(KdfParameterError::ParallelismTooLow);
        }
        if parallelism > KDF_MAX_PARALLELISM {
            return Err(KdfParameterError::ParallelismTooHigh);
        }
        Ok(Self {
            memory_kib,
            iterations,
            parallelism,
        })
    }

    /// Memory cost in KiB.
    #[must_use]
    pub const fn memory_kib(self) -> u32 {
        self.memory_kib
    }

    /// Iteration count.
    #[must_use]
    pub const fn iterations(self) -> u32 {
        self.iterations
    }

    /// Lane count.
    #[must_use]
    pub const fn parallelism(self) -> u32 {
        self.parallelism
    }
}

impl Default for KdfParameters {
    fn default() -> Self {
        // RFC 9106's second recommended Argon2id profile for memory-constrained environments.
        Self {
            memory_kib: 64 * 1024,
            iterations: 3,
            parallelism: 4,
        }
    }
}

/// Derives the 256-bit master wrapping key with Argon2id v1.3.
pub fn derive_master_password_key(
    password: &SecretBytes,
    salt: &[u8; ARGON2_SALT_LENGTH],
    parameters: KdfParameters,
) -> Result<SecretKey, CryptoError> {
    let parameters = Params::new(
        parameters.memory_kib,
        parameters.iterations,
        parameters.parallelism,
        Some(32),
    )
    .map_err(|_| CryptoError::PasswordDerivationFailed)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, parameters);
    let mut output = SecretKey::zeroed();
    argon2
        .hash_password_into(password.expose_secret(), salt, output.expose_secret_mut())
        .map_err(|_| CryptoError::PasswordDerivationFailed)?;
    Ok(output)
}

/// Derives a protected entry's secondary-password key with Argon2id v1.3.
///
/// The distinct function keeps call sites auditable. The primitive and parameter envelope match
/// master-password derivation, while every protected entry must supply its own salt.
pub fn derive_secondary_password_key(
    password: &SecretBytes,
    salt: &[u8; ARGON2_SALT_LENGTH],
    parameters: KdfParameters,
) -> Result<SecretKey, CryptoError> {
    derive_master_password_key(password, salt, parameters)
}

/// Derives the vault metadata key from the random root key.
pub fn derive_metadata_key(
    root_key: &SecretKey,
    vault_id: VaultId,
) -> Result<SecretKey, CryptoError> {
    derive_hkdf_key(
        root_key.expose_secret(),
        &vault_id.into_bytes(),
        METADATA_INFO,
    )
}

/// Derives the audit-log authentication key from the random root key.
pub fn derive_audit_key(root_key: &SecretKey, vault_id: VaultId) -> Result<SecretKey, CryptoError> {
    derive_hkdf_key(root_key.expose_secret(), &vault_id.into_bytes(), AUDIT_INFO)
}

/// Derives the wrapping key for a standard entry.
pub fn derive_ordinary_entry_kek(
    root_key: &SecretKey,
    entry_id: EntryId,
) -> Result<SecretKey, CryptoError> {
    derive_hkdf_key(
        root_key.expose_secret(),
        &entry_id.into_bytes(),
        ORDINARY_ENTRY_INFO,
    )
}

/// Derives a protected-entry wrapping key which depends on both root and secondary keys.
pub fn derive_protected_entry_kek(
    root_key: &SecretKey,
    secondary_key: &SecretKey,
    entry_id: EntryId,
) -> Result<SecretKey, CryptoError> {
    // Both fields are exactly 32 bytes, so this is an unambiguous fixed-width encoding.
    let mut input = Zeroizing::new([0_u8; 64]);
    input[..32].copy_from_slice(root_key.expose_secret());
    input[32..].copy_from_slice(secondary_key.expose_secret());
    derive_hkdf_key(&input[..], &entry_id.into_bytes(), PROTECTED_ENTRY_INFO)
}

fn derive_hkdf_key(
    input_key_material: &[u8],
    salt: &[u8],
    info: &[u8],
) -> Result<SecretKey, CryptoError> {
    let hkdf = Hkdf::<Sha256>::new(Some(salt), input_key_material);
    let mut output = SecretKey::zeroed();
    hkdf.expand(info, output.expose_secret_mut())
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    Ok(output)
}

#[cfg(test)]
mod tests {
    use mmp_domain::{CryptographicRandomError, CryptographicRandomSource, EntryId, VaultId};

    use super::{
        KDF_MAX_ITERATIONS, KDF_MAX_MEMORY_KIB, KDF_MAX_PARALLELISM, KDF_MIN_ITERATIONS,
        KDF_MIN_MEMORY_KIB, KdfParameterError, KdfParameters, derive_audit_key,
        derive_metadata_key, derive_ordinary_entry_kek, derive_protected_entry_kek,
        derive_secondary_password_key,
    };
    use crate::{CryptoError, SecretBytes, SecretKey, open_key, seal_key_with_random_nonce};

    struct FixedRandom;

    impl CryptographicRandomSource for FixedRandom {
        fn fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), CryptographicRandomError> {
            destination.fill(0x55);
            Ok(())
        }
    }

    #[test]
    fn rejects_resource_exhaustion_and_weak_kdf_parameters() {
        let defaults = KdfParameters::default();
        assert_eq!(defaults.memory_kib(), 64 * 1024);
        assert_eq!(defaults.iterations(), 3);
        assert_eq!(defaults.parallelism(), 4);

        assert_eq!(
            KdfParameters::new(KDF_MIN_MEMORY_KIB - 1, KDF_MIN_ITERATIONS, 1),
            Err(KdfParameterError::MemoryTooLow)
        );
        assert_eq!(
            KdfParameters::new(KDF_MAX_MEMORY_KIB + 1, KDF_MIN_ITERATIONS, 1),
            Err(KdfParameterError::MemoryTooHigh)
        );
        assert_eq!(
            KdfParameters::new(KDF_MIN_MEMORY_KIB, KDF_MIN_ITERATIONS - 1, 1),
            Err(KdfParameterError::IterationsTooLow)
        );
        assert_eq!(
            KdfParameters::new(KDF_MIN_MEMORY_KIB, KDF_MAX_ITERATIONS + 1, 1),
            Err(KdfParameterError::IterationsTooHigh)
        );
        assert_eq!(
            KdfParameters::new(KDF_MIN_MEMORY_KIB, KDF_MIN_ITERATIONS, 0),
            Err(KdfParameterError::ParallelismTooLow)
        );
        assert_eq!(
            KdfParameters::new(
                KDF_MIN_MEMORY_KIB,
                KDF_MIN_ITERATIONS,
                KDF_MAX_PARALLELISM + 1,
            ),
            Err(KdfParameterError::ParallelismTooHigh)
        );
    }

    #[test]
    fn key_purposes_and_entry_modes_are_domain_separated() {
        let root = SecretKey::from_bytes([0x11; 32]);
        let secondary = SecretKey::from_bytes([0x22; 32]);
        let vault_id = VaultId::from_u128(7);
        let entry_id = EntryId::from_u128(9);

        let metadata = derive_metadata_key(&root, vault_id)
            .unwrap_or_else(|error| panic!("metadata key derivation failed: {error:?}"));
        let audit = derive_audit_key(&root, vault_id)
            .unwrap_or_else(|error| panic!("audit key derivation failed: {error:?}"));
        let ordinary = derive_ordinary_entry_kek(&root, entry_id)
            .unwrap_or_else(|error| panic!("ordinary KEK derivation failed: {error:?}"));
        let protected = derive_protected_entry_kek(&root, &secondary, entry_id)
            .unwrap_or_else(|error| panic!("protected KEK derivation failed: {error:?}"));

        assert_ne!(metadata.expose_secret(), audit.expose_secret());
        assert_ne!(ordinary.expose_secret(), protected.expose_secret());
    }

    #[test]
    fn protected_entry_key_requires_correct_secondary_password() {
        let parameters = KdfParameters::new(KDF_MIN_MEMORY_KIB, KDF_MIN_ITERATIONS, 1)
            .unwrap_or_else(|error| panic!("test KDF parameters rejected: {error:?}"));
        let correct_password = SecretBytes::from_utf8("synthetic secondary password".to_owned());
        let wrong_password = SecretBytes::from_utf8("incorrect synthetic password".to_owned());
        let salt = [0x44; 16];
        let correct_secondary = derive_secondary_password_key(&correct_password, &salt, parameters)
            .unwrap_or_else(|error| panic!("secondary derivation failed: {error:?}"));
        let wrong_secondary = derive_secondary_password_key(&wrong_password, &salt, parameters)
            .unwrap_or_else(|error| panic!("wrong secondary derivation failed: {error:?}"));
        let root = SecretKey::from_bytes([0x22; 32]);
        let entry_id = EntryId::from_u128(91);
        let correct_kek = derive_protected_entry_kek(&root, &correct_secondary, entry_id)
            .unwrap_or_else(|error| panic!("correct KEK derivation failed: {error:?}"));
        let wrong_kek = derive_protected_entry_kek(&root, &wrong_secondary, entry_id)
            .unwrap_or_else(|error| panic!("wrong KEK derivation failed: {error:?}"));
        let dek = SecretKey::from_bytes([0x33; 32]);
        let aad = b"synthetic protected entry binding";
        let wrapped = seal_key_with_random_nonce(&correct_kek, &dek, aad, &mut FixedRandom)
            .unwrap_or_else(|error| panic!("DEK wrapping failed: {error:?}"));

        let opened = open_key(&correct_kek, &wrapped, aad)
            .unwrap_or_else(|error| panic!("correct secondary password failed: {error:?}"));
        assert_eq!(opened.expose_secret(), dek.expose_secret());
        assert!(matches!(
            open_key(&wrong_kek, &wrapped, aad),
            Err(CryptoError::AuthenticationFailed)
        ));
    }
}
