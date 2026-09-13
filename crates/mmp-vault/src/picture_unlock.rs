use mmp_crypto::{
    ARGON2_SALT_LENGTH, AeadBlob, CryptoError, KdfParameterError, KdfParameters, SecretBytes,
    XCHACHA20_TAG_LENGTH, derive_master_password_key, open, seal_with_random_nonce, sha256_digest,
};
use mmp_domain::{CryptographicRandomSource, VaultId};

/// Eight-byte signature of a picture-unlock sidecar.
pub const PICTURE_UNLOCK_MAGIC: [u8; 8] = *b"CNPICT01";
/// First picture-unlock sidecar version.
pub const PICTURE_UNLOCK_VERSION: u16 = 1;
/// Fixed bytes before the variable recovery-password ciphertext.
pub const PICTURE_UNLOCK_HEADER_LENGTH: usize = 114;
/// Largest unlock image accepted before hashing: 32 MiB.
pub const MAX_PICTURE_UNLOCK_IMAGE_LENGTH: usize = 32 * 1024 * 1024;
/// Largest canonical gesture input accepted by this format.
pub const MAX_PICTURE_GESTURE_INPUT_LENGTH: usize = 128;
/// Largest text recovery password wrapped by this format.
pub const MAX_WRAPPED_RECOVERY_PASSWORD_LENGTH: usize = 1_024;

const AAD_LENGTH: usize = 90;

/// Failure while constructing a picture-unlock sidecar.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PictureUnlockCreationError {
    /// The reserved zero vault identifier was supplied.
    InvalidVaultId,
    /// The image was empty or exceeded the fixed resource ceiling.
    InvalidImageLength,
    /// The canonical gesture input was empty or exceeded the fixed resource ceiling.
    InvalidGestureLength,
    /// The recovery password was empty or exceeded the fixed resource ceiling.
    InvalidRecoveryPasswordLength,
    /// The operating-system random source failed or returned an all-zero salt.
    RandomSourceFailed,
    /// Key derivation or authenticated encryption failed.
    CryptographicFailure,
}

/// Strict parser failure before a picture gesture is evaluated.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PictureUnlockFormatError {
    /// The input cannot contain the fixed header and authentication tag.
    Truncated,
    /// The signature does not match.
    InvalidMagic,
    /// The sidecar version is unsupported.
    UnsupportedVersion,
    /// The encoded fixed-header length is invalid.
    InvalidHeaderLength,
    /// The reserved zero vault identifier was encoded.
    InvalidVaultId,
    /// KDF parameters are weak or exceed the resource ceiling.
    InvalidKdfParameters(KdfParameterError),
    /// The recovery-password ciphertext length is invalid.
    InvalidCiphertextLength,
    /// The declared length does not consume the whole sidecar.
    LengthMismatch,
}

/// Failure while opening a picture-unlock sidecar.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PictureUnlockOpenError {
    /// The sidecar was not a strict supported encoding.
    Format(PictureUnlockFormatError),
    /// The image, gesture, authentication tag, or encrypted contents did not authenticate.
    AuthenticationFailed,
}

/// Authenticated output of a picture-unlock sidecar.
pub struct OpenedPictureUnlockV1 {
    vault_id: VaultId,
    recovery_password: SecretBytes,
}

/// Lock-screen-readable binding fields from a strictly parsed sidecar.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PictureUnlockPublicInfoV1 {
    vault_id: VaultId,
    image_digest: [u8; 32],
}

impl PictureUnlockPublicInfoV1 {
    /// Unauthenticated vault ID used only to locate the matching encrypted vault.
    #[must_use]
    pub const fn vault_id(self) -> VaultId {
        self.vault_id
    }

    /// SHA-256 digest naming the lock-screen-visible local image.
    #[must_use]
    pub const fn image_digest(self) -> [u8; 32] {
        self.image_digest
    }
}

impl OpenedPictureUnlockV1 {
    /// Vault identifier authenticated by the sidecar.
    #[must_use]
    pub const fn vault_id(&self) -> VaultId {
        self.vault_id
    }

    /// Consumes the result and transfers its zeroizing recovery password to the vault opener.
    #[must_use]
    pub fn into_recovery_password(self) -> SecretBytes {
        self.recovery_password
    }
}

impl From<CryptoError> for PictureUnlockCreationError {
    fn from(error: CryptoError) -> Self {
        match error {
            CryptoError::RandomSourceFailed => Self::RandomSourceFailed,
            _ => Self::CryptographicFailure,
        }
    }
}

/// Creates an in-memory picture-unlock sidecar without modifying the vault container.
pub fn create_picture_unlock_v1<R>(
    vault_id: VaultId,
    image_bytes: &[u8],
    gesture: &SecretBytes,
    recovery_password: &SecretBytes,
    kdf_parameters: KdfParameters,
    random: &mut R,
) -> Result<Vec<u8>, PictureUnlockCreationError>
where
    R: CryptographicRandomSource,
{
    if vault_id.is_zero() {
        return Err(PictureUnlockCreationError::InvalidVaultId);
    }
    if image_bytes.is_empty() || image_bytes.len() > MAX_PICTURE_UNLOCK_IMAGE_LENGTH {
        return Err(PictureUnlockCreationError::InvalidImageLength);
    }
    if gesture.expose_secret().is_empty()
        || gesture.expose_secret().len() > MAX_PICTURE_GESTURE_INPUT_LENGTH
    {
        return Err(PictureUnlockCreationError::InvalidGestureLength);
    }
    let password_length = recovery_password.expose_secret().len();
    if password_length == 0 || password_length > MAX_WRAPPED_RECOVERY_PASSWORD_LENGTH {
        return Err(PictureUnlockCreationError::InvalidRecoveryPasswordLength);
    }

    let mut salt = [0_u8; ARGON2_SALT_LENGTH];
    random
        .fill_bytes(&mut salt)
        .map_err(|_| PictureUnlockCreationError::RandomSourceFailed)?;
    if salt.iter().all(|byte| *byte == 0) {
        return Err(PictureUnlockCreationError::RandomSourceFailed);
    }

    let image_digest = sha256_digest(image_bytes);
    let aad = encode_aad(
        vault_id,
        image_digest,
        kdf_parameters,
        salt,
        password_length as u16,
    );
    let key = derive_master_password_key(gesture, &salt, kdf_parameters)?;
    let wrapped = seal_with_random_nonce(&key, recovery_password, &aad, random)?;
    let mut encoded =
        Vec::with_capacity(PICTURE_UNLOCK_HEADER_LENGTH + password_length + XCHACHA20_TAG_LENGTH);
    encoded.extend_from_slice(&aad);
    encoded.extend_from_slice(wrapped.nonce());
    encoded.extend_from_slice(wrapped.ciphertext());
    encoded.extend_from_slice(wrapped.tag());
    Ok(encoded)
}

/// Strictly parses and authenticates a picture-unlock sidecar.
pub fn open_picture_unlock_v1(
    sidecar: &[u8],
    image_bytes: &[u8],
    gesture: &SecretBytes,
) -> Result<OpenedPictureUnlockV1, PictureUnlockOpenError> {
    if image_bytes.is_empty()
        || image_bytes.len() > MAX_PICTURE_UNLOCK_IMAGE_LENGTH
        || gesture.expose_secret().is_empty()
        || gesture.expose_secret().len() > MAX_PICTURE_GESTURE_INPUT_LENGTH
    {
        return Err(PictureUnlockOpenError::AuthenticationFailed);
    }
    let parsed = parse_sidecar(sidecar).map_err(PictureUnlockOpenError::Format)?;
    if sha256_digest(image_bytes) != parsed.image_digest {
        return Err(PictureUnlockOpenError::AuthenticationFailed);
    }
    let key = derive_master_password_key(gesture, &parsed.salt, parsed.kdf_parameters)
        .map_err(|_| PictureUnlockOpenError::AuthenticationFailed)?;
    let password = open(&key, &parsed.wrapped_password, parsed.aad)
        .map_err(|_| PictureUnlockOpenError::AuthenticationFailed)?;
    Ok(OpenedPictureUnlockV1 {
        vault_id: parsed.vault_id,
        recovery_password: password,
    })
}

/// Strictly parses public sidecar bindings without evaluating a gesture.
///
/// The returned fields remain unauthenticated until [`open_picture_unlock_v1`] succeeds.
pub fn inspect_picture_unlock_v1(
    sidecar: &[u8],
) -> Result<PictureUnlockPublicInfoV1, PictureUnlockFormatError> {
    let parsed = parse_sidecar(sidecar)?;
    Ok(PictureUnlockPublicInfoV1 {
        vault_id: parsed.vault_id,
        image_digest: parsed.image_digest,
    })
}

struct ParsedPictureUnlock<'a> {
    vault_id: VaultId,
    image_digest: [u8; 32],
    kdf_parameters: KdfParameters,
    salt: [u8; ARGON2_SALT_LENGTH],
    aad: &'a [u8],
    wrapped_password: AeadBlob,
}

fn parse_sidecar(sidecar: &[u8]) -> Result<ParsedPictureUnlock<'_>, PictureUnlockFormatError> {
    if sidecar.len() < PICTURE_UNLOCK_HEADER_LENGTH + XCHACHA20_TAG_LENGTH {
        return Err(PictureUnlockFormatError::Truncated);
    }
    if sidecar[..8] != PICTURE_UNLOCK_MAGIC {
        return Err(PictureUnlockFormatError::InvalidMagic);
    }
    if u16::from_be_bytes(copy_array(&sidecar[8..10])) != PICTURE_UNLOCK_VERSION {
        return Err(PictureUnlockFormatError::UnsupportedVersion);
    }
    if usize::from(u16::from_be_bytes(copy_array(&sidecar[10..12]))) != PICTURE_UNLOCK_HEADER_LENGTH
    {
        return Err(PictureUnlockFormatError::InvalidHeaderLength);
    }
    let vault_id = VaultId::from_bytes(copy_array(&sidecar[12..28]));
    if vault_id.is_zero() {
        return Err(PictureUnlockFormatError::InvalidVaultId);
    }
    let image_digest = copy_array(&sidecar[28..60]);
    let kdf_parameters = KdfParameters::new(
        u32::from_be_bytes(copy_array(&sidecar[60..64])),
        u32::from_be_bytes(copy_array(&sidecar[64..68])),
        u32::from_be_bytes(copy_array(&sidecar[68..72])),
    )
    .map_err(PictureUnlockFormatError::InvalidKdfParameters)?;
    let salt = copy_array(&sidecar[72..88]);
    let ciphertext_length = usize::from(u16::from_be_bytes(copy_array(&sidecar[88..90])));
    if ciphertext_length == 0 || ciphertext_length > MAX_WRAPPED_RECOVERY_PASSWORD_LENGTH {
        return Err(PictureUnlockFormatError::InvalidCiphertextLength);
    }
    let expected_length = PICTURE_UNLOCK_HEADER_LENGTH
        .checked_add(ciphertext_length)
        .and_then(|length| length.checked_add(XCHACHA20_TAG_LENGTH))
        .ok_or(PictureUnlockFormatError::LengthMismatch)?;
    if sidecar.len() != expected_length {
        return Err(PictureUnlockFormatError::LengthMismatch);
    }

    let nonce = copy_array(&sidecar[AAD_LENGTH..PICTURE_UNLOCK_HEADER_LENGTH]);
    let ciphertext_end = PICTURE_UNLOCK_HEADER_LENGTH + ciphertext_length;
    let ciphertext = sidecar[PICTURE_UNLOCK_HEADER_LENGTH..ciphertext_end].to_vec();
    let tag = copy_array(&sidecar[ciphertext_end..]);
    Ok(ParsedPictureUnlock {
        vault_id,
        image_digest,
        kdf_parameters,
        salt,
        aad: &sidecar[..AAD_LENGTH],
        wrapped_password: AeadBlob::from_parts(nonce, ciphertext, tag),
    })
}

fn encode_aad(
    vault_id: VaultId,
    image_digest: [u8; 32],
    parameters: KdfParameters,
    salt: [u8; ARGON2_SALT_LENGTH],
    ciphertext_length: u16,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_LENGTH);
    aad.extend_from_slice(&PICTURE_UNLOCK_MAGIC);
    aad.extend_from_slice(&PICTURE_UNLOCK_VERSION.to_be_bytes());
    aad.extend_from_slice(&(PICTURE_UNLOCK_HEADER_LENGTH as u16).to_be_bytes());
    aad.extend_from_slice(&vault_id.into_bytes());
    aad.extend_from_slice(&image_digest);
    aad.extend_from_slice(&parameters.memory_kib().to_be_bytes());
    aad.extend_from_slice(&parameters.iterations().to_be_bytes());
    aad.extend_from_slice(&parameters.parallelism().to_be_bytes());
    aad.extend_from_slice(&salt);
    aad.extend_from_slice(&ciphertext_length.to_be_bytes());
    aad
}

fn copy_array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    let mut output = [0_u8; N];
    output.copy_from_slice(bytes);
    output
}

#[cfg(test)]
mod tests {
    use mmp_crypto::{KDF_MIN_ITERATIONS, KDF_MIN_MEMORY_KIB, KdfParameters, SecretBytes};
    use mmp_domain::{CryptographicRandomError, CryptographicRandomSource, VaultId};

    use super::{
        PictureUnlockFormatError, PictureUnlockOpenError, create_picture_unlock_v1,
        open_picture_unlock_v1,
    };

    struct SyntheticRandom(u8);

    impl CryptographicRandomSource for SyntheticRandom {
        fn fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), CryptographicRandomError> {
            destination.fill(self.0);
            self.0 = self.0.wrapping_add(1);
            Ok(())
        }
    }

    fn parameters() -> KdfParameters {
        KdfParameters::new(KDF_MIN_MEMORY_KIB, KDF_MIN_ITERATIONS, 1)
            .unwrap_or_else(|error| panic!("test KDF parameters rejected: {error:?}"))
    }

    #[test]
    fn picture_wrapper_requires_matching_image_gesture_and_authenticated_bytes() {
        let vault_id = VaultId::from_u128(91);
        let image = b"synthetic local image bytes";
        let gesture = SecretBytes::new(b"synthetic ordered gesture".to_vec());
        let password = SecretBytes::from_utf8("synthetic recovery password".to_owned());
        let sidecar = create_picture_unlock_v1(
            vault_id,
            image,
            &gesture,
            &password,
            parameters(),
            &mut SyntheticRandom(0x41),
        )
        .unwrap_or_else(|error| panic!("picture wrapper creation failed: {error:?}"));

        let opened = open_picture_unlock_v1(&sidecar, image, &gesture)
            .unwrap_or_else(|error| panic!("picture wrapper open failed: {error:?}"));
        assert_eq!(opened.vault_id(), vault_id);
        assert_eq!(
            opened.into_recovery_password().expose_secret(),
            password.expose_secret()
        );
        let wrong_gesture = SecretBytes::new(b"different ordered gesture".to_vec());
        assert_eq!(
            open_picture_unlock_v1(&sidecar, image, &wrong_gesture)
                .err()
                .unwrap_or(PictureUnlockOpenError::Format(
                    PictureUnlockFormatError::Truncated
                )),
            PictureUnlockOpenError::AuthenticationFailed
        );
        assert_eq!(
            open_picture_unlock_v1(&sidecar, b"different image", &gesture)
                .err()
                .unwrap_or(PictureUnlockOpenError::Format(
                    PictureUnlockFormatError::Truncated
                )),
            PictureUnlockOpenError::AuthenticationFailed
        );

        let mut tampered = sidecar;
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert_eq!(
            open_picture_unlock_v1(&tampered, image, &gesture)
                .err()
                .unwrap_or(PictureUnlockOpenError::Format(
                    PictureUnlockFormatError::Truncated
                )),
            PictureUnlockOpenError::AuthenticationFailed
        );
    }
}
