use core::fmt;

use mmp_crypto::{
    ARGON2_SALT_LENGTH, AeadBlob, CryptoError, KdfParameterError, KdfParameters, SecretBytes,
    SecretKey, XCHACHA20_NONCE_LENGTH, XCHACHA20_TAG_LENGTH, derive_master_password_key,
    derive_metadata_key, generate_secret_key, open, open_key, seal_key_with_random_nonce,
    seal_with_random_nonce,
};
use mmp_domain::{CryptographicRandomSource, VaultId};

/// Eight-byte container signature.
pub const MAGIC: [u8; 8] = *b"MMPVAULT";
/// First experimental container version.
pub const CONTAINER_VERSION: u16 = 1;
/// Fixed v1 header size in bytes.
pub const HEADER_LENGTH: usize = 173;
/// Parser and creation ceiling for the encrypted payload: 64 MiB.
pub const MAX_ENCRYPTED_PAYLOAD_LENGTH: usize = 64 * 1024 * 1024;

const KDF_ALGORITHM_ARGON2ID: u8 = 1;
const AEAD_ALGORITHM_XCHACHA20_POLY1305: u8 = 1;
const INITIAL_REVISION: u64 = 1;
const ROOT_AAD_CONTEXT: &[u8] = b"CipherNest root-wrap AAD v1";
const PAYLOAD_AAD_CONTEXT: &[u8] = b"CipherNest payload AAD v1";

/// Strict parsing, resource-validation, or authenticated-opening failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VaultFormatError {
    /// The input is shorter than the fixed v1 header and payload tag.
    Truncated,
    /// The eight-byte signature does not match.
    InvalidMagic,
    /// The container version is not supported.
    UnsupportedVersion,
    /// The encoded header length does not match the only accepted v1 layout.
    InvalidHeaderLength,
    /// The vault identifier is the reserved all-zero value.
    InvalidVaultId,
    /// Revision zero is reserved and cannot represent an existing vault.
    InvalidRevision,
    /// The revision counter cannot be incremented without wrapping.
    RevisionOverflow,
    /// A KDF or AEAD identifier is unknown.
    UnsupportedAlgorithm,
    /// KDF parameters are weak or exceed the parser resource ceiling.
    InvalidKdfParameters(KdfParameterError),
    /// The payload length exceeds the parser resource ceiling.
    PayloadTooLarge,
    /// The declared payload length does not exactly consume the file.
    LengthMismatch,
    /// The operating-system cryptographic random source failed.
    RandomSourceFailed,
    /// Authentication or a cryptographic operation failed.
    CryptographicFailure,
}

impl From<CryptoError> for VaultFormatError {
    fn from(error: CryptoError) -> Self {
        match error {
            CryptoError::RandomSourceFailed => Self::RandomSourceFailed,
            _ => Self::CryptographicFailure,
        }
    }
}

/// Authenticated result of opening a v1 vault.
pub struct OpenedVault {
    vault_id: VaultId,
    revision: u64,
    root_key: SecretKey,
    payload: SecretBytes,
    root_binding: RootHeaderBindingV1,
}

impl OpenedVault {
    /// Authenticated vault identity.
    #[must_use]
    pub const fn vault_id(&self) -> VaultId {
        self.vault_id
    }

    /// Authenticated revision number.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// Root key retained by the authenticated application service until the session locks.
    #[must_use]
    pub const fn root_key(&self) -> &SecretKey {
        &self.root_key
    }

    /// Authenticated decrypted payload.
    #[must_use]
    pub const fn payload(&self) -> &SecretBytes {
        &self.payload
    }
}

impl fmt::Debug for OpenedVault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpenedVault")
            .field("vault_id", &"[REDACTED]")
            .field("revision", &self.revision)
            .field("root_key", &"[REDACTED]")
            .field("payload", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug)]
struct HeaderV1 {
    vault_id: VaultId,
    revision: u64,
    kdf_parameters: KdfParameters,
    kdf_salt: [u8; ARGON2_SALT_LENGTH],
    wrapped_root: AeadBlob,
    payload_nonce: [u8; XCHACHA20_NONCE_LENGTH],
    payload_length: usize,
}

#[derive(Debug, Eq, PartialEq)]
struct RootHeaderBindingV1 {
    vault_id: VaultId,
    kdf_parameters: KdfParameters,
    kdf_salt: [u8; ARGON2_SALT_LENGTH],
    wrapped_root_nonce: [u8; XCHACHA20_NONCE_LENGTH],
    wrapped_root_ciphertext: [u8; 32],
    wrapped_root_tag: [u8; XCHACHA20_TAG_LENGTH],
}

impl RootHeaderBindingV1 {
    fn from_header(header: &HeaderV1) -> Result<Self, VaultFormatError> {
        let wrapped_root_ciphertext = header
            .wrapped_root
            .ciphertext()
            .try_into()
            .map_err(|_| VaultFormatError::CryptographicFailure)?;
        Ok(Self {
            vault_id: header.vault_id,
            kdf_parameters: header.kdf_parameters,
            kdf_salt: header.kdf_salt,
            wrapped_root_nonce: *header.wrapped_root.nonce(),
            wrapped_root_ciphertext,
            wrapped_root_tag: *header.wrapped_root.tag(),
        })
    }
}

/// Creates an in-memory experimental v1 container using only caller-owned synthetic payload data.
///
/// No disk write is performed. Production atomic persistence is a separate milestone gate.
pub fn create_vault_v1<R>(
    master_password: &SecretBytes,
    payload: &SecretBytes,
    kdf_parameters: KdfParameters,
    random: &mut R,
) -> Result<Vec<u8>, VaultFormatError>
where
    R: CryptographicRandomSource,
{
    let payload_length = payload.expose_secret().len();
    if payload_length > MAX_ENCRYPTED_PAYLOAD_LENGTH {
        return Err(VaultFormatError::PayloadTooLarge);
    }

    let mut vault_id_bytes = [0_u8; 16];
    fill_random(random, &mut vault_id_bytes)?;
    let vault_id = VaultId::from_bytes(vault_id_bytes);
    if vault_id.is_zero() {
        return Err(VaultFormatError::RandomSourceFailed);
    }
    let mut kdf_salt = [0_u8; ARGON2_SALT_LENGTH];
    fill_random(random, &mut kdf_salt)?;

    let root_key = generate_secret_key(random)?;
    let master_key = derive_master_password_key(master_password, &kdf_salt, kdf_parameters)?;
    let root_aad = root_associated_data(vault_id, kdf_parameters, &kdf_salt);
    let wrapped_root = seal_key_with_random_nonce(&master_key, &root_key, &root_aad, random)?;

    let metadata_key = derive_metadata_key(&root_key, vault_id)?;
    let payload_aad = payload_associated_data(vault_id, INITIAL_REVISION, payload_length);
    let encrypted_payload = seal_with_random_nonce(&metadata_key, payload, &payload_aad, random)?;

    let header = HeaderV1 {
        vault_id,
        revision: INITIAL_REVISION,
        kdf_parameters,
        kdf_salt,
        wrapped_root,
        payload_nonce: *encrypted_payload.nonce(),
        payload_length,
    };
    let mut container = encode_header(&header);
    container.extend_from_slice(encrypted_payload.ciphertext());
    container.extend_from_slice(encrypted_payload.tag());
    Ok(container)
}

/// Strictly parses and authenticates an in-memory v1 container.
pub fn open_vault_v1(
    container: &[u8],
    master_password: &SecretBytes,
) -> Result<OpenedVault, VaultFormatError> {
    let header = parse_header(container)?;
    let payload_end = HEADER_LENGTH
        .checked_add(header.payload_length)
        .ok_or(VaultFormatError::LengthMismatch)?;
    let tag_end = payload_end
        .checked_add(XCHACHA20_TAG_LENGTH)
        .ok_or(VaultFormatError::LengthMismatch)?;
    if tag_end != container.len() {
        return Err(VaultFormatError::LengthMismatch);
    }

    let master_key =
        derive_master_password_key(master_password, &header.kdf_salt, header.kdf_parameters)?;
    let root_aad = root_associated_data(header.vault_id, header.kdf_parameters, &header.kdf_salt);
    let root_key = open_key(&master_key, &header.wrapped_root, &root_aad)
        .map_err(|_| VaultFormatError::CryptographicFailure)?;

    let payload_tag: [u8; XCHACHA20_TAG_LENGTH] = container[payload_end..tag_end]
        .try_into()
        .map_err(|_| VaultFormatError::LengthMismatch)?;
    let payload_blob = AeadBlob::from_parts(
        header.payload_nonce,
        container[HEADER_LENGTH..payload_end].to_vec(),
        payload_tag,
    );
    let metadata_key = derive_metadata_key(&root_key, header.vault_id)?;
    let payload_aad =
        payload_associated_data(header.vault_id, header.revision, header.payload_length);
    let payload = open(&metadata_key, &payload_blob, &payload_aad)
        .map_err(|_| VaultFormatError::CryptographicFailure)?;

    let root_binding = RootHeaderBindingV1::from_header(&header)?;
    Ok(OpenedVault {
        vault_id: header.vault_id,
        revision: header.revision,
        root_key,
        payload,
        root_binding,
    })
}

/// Opens a later container using the root-key capability retained from a prior full password open.
///
/// The immutable password/KDF/root-wrapping header must exactly match the authenticated binding.
/// The payload is still authenticated with its revision-bound AEAD tag. This path is intended for
/// same-session commits so routine saves do not retain or request the master password again.
pub(crate) fn open_vault_v1_with_authenticated_root(
    container: &[u8],
    authenticated: &OpenedVault,
) -> Result<OpenedVault, VaultFormatError> {
    let header = parse_header(container)?;
    if RootHeaderBindingV1::from_header(&header)? != authenticated.root_binding {
        return Err(VaultFormatError::CryptographicFailure);
    }
    let payload = open_payload_with_root(container, &header, authenticated.root_key())?;
    Ok(OpenedVault {
        vault_id: header.vault_id,
        revision: header.revision,
        root_key: SecretKey::from_bytes(*authenticated.root_key().expose_secret()),
        payload,
        root_binding: RootHeaderBindingV1::from_header(&header)?,
    })
}

/// Authenticates a v1 container and changes only the password-derived root-key wrapping fields.
///
/// The existing encrypted payload and its tag are copied byte-for-byte. This is the low-level
/// primitive required for changing a master password without rotating the random vault root key.
/// A higher-level application transaction remains responsible for audit events and persistence.
pub fn rewrap_master_password_v1<R>(
    container: &[u8],
    current_master_password: &SecretBytes,
    new_master_password: &SecretBytes,
    new_kdf_parameters: KdfParameters,
    random: &mut R,
) -> Result<Vec<u8>, VaultFormatError>
where
    R: CryptographicRandomSource,
{
    // Parse first so we can retain the authenticated header values. Opening the complete vault is
    // intentional: a valid root wrap is not enough to authorize rewriting a tampered payload.
    let old_header = parse_header(container)?;
    let opened = open_vault_v1(container, current_master_password)?;

    let mut new_kdf_salt = [0_u8; ARGON2_SALT_LENGTH];
    fill_random(random, &mut new_kdf_salt)?;
    if new_kdf_salt.iter().all(|byte| *byte == 0) {
        return Err(VaultFormatError::RandomSourceFailed);
    }

    let new_master_key =
        derive_master_password_key(new_master_password, &new_kdf_salt, new_kdf_parameters)?;
    let new_root_aad = root_associated_data(old_header.vault_id, new_kdf_parameters, &new_kdf_salt);
    let new_wrapped_root =
        seal_key_with_random_nonce(&new_master_key, opened.root_key(), &new_root_aad, random)?;

    let new_header = HeaderV1 {
        vault_id: old_header.vault_id,
        revision: old_header.revision,
        kdf_parameters: new_kdf_parameters,
        kdf_salt: new_kdf_salt,
        wrapped_root: new_wrapped_root,
        payload_nonce: old_header.payload_nonce,
        payload_length: old_header.payload_length,
    };
    let mut rewrapped = encode_header(&new_header);
    rewrapped.extend_from_slice(&container[HEADER_LENGTH..]);
    Ok(rewrapped)
}

/// Authenticates the current container and replaces its opaque payload at the next revision.
///
/// The existing vault identity, KDF descriptor, and wrapped root key remain byte-for-byte stable.
/// A fresh payload nonce is mandatory. Persistence and expected-revision conflict checking remain
/// responsibilities of the higher-level save transaction.
pub fn replace_vault_payload_v1<R>(
    container: &[u8],
    master_password: &SecretBytes,
    new_payload: &SecretBytes,
    random: &mut R,
) -> Result<Vec<u8>, VaultFormatError>
where
    R: CryptographicRandomSource,
{
    let payload_length = new_payload.expose_secret().len();
    if payload_length > MAX_ENCRYPTED_PAYLOAD_LENGTH {
        return Err(VaultFormatError::PayloadTooLarge);
    }
    let old_header = parse_header(container)?;
    let opened = open_vault_v1(container, master_password)?;
    let new_revision = old_header
        .revision
        .checked_add(1)
        .ok_or(VaultFormatError::RevisionOverflow)?;
    let metadata_key = derive_metadata_key(opened.root_key(), old_header.vault_id)?;
    let payload_aad = payload_associated_data(old_header.vault_id, new_revision, payload_length);
    let encrypted_payload =
        seal_with_random_nonce(&metadata_key, new_payload, &payload_aad, random)?;

    let new_header = HeaderV1 {
        vault_id: old_header.vault_id,
        revision: new_revision,
        kdf_parameters: old_header.kdf_parameters,
        kdf_salt: old_header.kdf_salt,
        wrapped_root: old_header.wrapped_root,
        payload_nonce: *encrypted_payload.nonce(),
        payload_length,
    };
    let mut updated = encode_header(&new_header);
    updated.extend_from_slice(encrypted_payload.ciphertext());
    updated.extend_from_slice(encrypted_payload.tag());
    Ok(updated)
}

/// Replaces a payload using a previously authenticated root-key context instead of retaining the
/// master password for the unlocked session.
pub(crate) fn replace_vault_payload_with_authenticated_root_v1<R>(
    container: &[u8],
    authenticated: &OpenedVault,
    new_payload: &SecretBytes,
    random: &mut R,
) -> Result<Vec<u8>, VaultFormatError>
where
    R: CryptographicRandomSource,
{
    let payload_length = new_payload.expose_secret().len();
    if payload_length > MAX_ENCRYPTED_PAYLOAD_LENGTH {
        return Err(VaultFormatError::PayloadTooLarge);
    }
    let old_header = parse_header(container)?;
    let current = open_vault_v1_with_authenticated_root(container, authenticated)?;
    if current.revision() != authenticated.revision()
        || current.payload().expose_secret() != authenticated.payload().expose_secret()
    {
        return Err(VaultFormatError::CryptographicFailure);
    }
    let new_revision = old_header
        .revision
        .checked_add(1)
        .ok_or(VaultFormatError::RevisionOverflow)?;
    let metadata_key = derive_metadata_key(authenticated.root_key(), old_header.vault_id)?;
    let payload_aad = payload_associated_data(old_header.vault_id, new_revision, payload_length);
    let encrypted_payload =
        seal_with_random_nonce(&metadata_key, new_payload, &payload_aad, random)?;
    let new_header = HeaderV1 {
        vault_id: old_header.vault_id,
        revision: new_revision,
        kdf_parameters: old_header.kdf_parameters,
        kdf_salt: old_header.kdf_salt,
        wrapped_root: old_header.wrapped_root,
        payload_nonce: *encrypted_payload.nonce(),
        payload_length,
    };
    let mut updated = encode_header(&new_header);
    updated.extend_from_slice(encrypted_payload.ciphertext());
    updated.extend_from_slice(encrypted_payload.tag());
    Ok(updated)
}

fn open_payload_with_root(
    container: &[u8],
    header: &HeaderV1,
    root_key: &SecretKey,
) -> Result<SecretBytes, VaultFormatError> {
    let payload_end = HEADER_LENGTH
        .checked_add(header.payload_length)
        .ok_or(VaultFormatError::LengthMismatch)?;
    let tag_end = payload_end
        .checked_add(XCHACHA20_TAG_LENGTH)
        .ok_or(VaultFormatError::LengthMismatch)?;
    if tag_end != container.len() {
        return Err(VaultFormatError::LengthMismatch);
    }
    let payload_tag: [u8; XCHACHA20_TAG_LENGTH] = container[payload_end..tag_end]
        .try_into()
        .map_err(|_| VaultFormatError::LengthMismatch)?;
    let payload_blob = AeadBlob::from_parts(
        header.payload_nonce,
        container[HEADER_LENGTH..payload_end].to_vec(),
        payload_tag,
    );
    let metadata_key = derive_metadata_key(root_key, header.vault_id)?;
    let payload_aad =
        payload_associated_data(header.vault_id, header.revision, header.payload_length);
    open(&metadata_key, &payload_blob, &payload_aad)
        .map_err(|_| VaultFormatError::CryptographicFailure)
}

fn fill_random<R>(random: &mut R, destination: &mut [u8]) -> Result<(), VaultFormatError>
where
    R: CryptographicRandomSource,
{
    random
        .fill_bytes(destination)
        .map_err(|_| VaultFormatError::RandomSourceFailed)
}

fn root_associated_data(
    vault_id: VaultId,
    parameters: KdfParameters,
    salt: &[u8; ARGON2_SALT_LENGTH],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(96);
    aad.extend_from_slice(ROOT_AAD_CONTEXT);
    aad.extend_from_slice(&MAGIC);
    aad.extend_from_slice(&CONTAINER_VERSION.to_be_bytes());
    aad.extend_from_slice(&(HEADER_LENGTH as u32).to_be_bytes());
    aad.extend_from_slice(&vault_id.into_bytes());
    aad.push(KDF_ALGORITHM_ARGON2ID);
    aad.extend_from_slice(&parameters.memory_kib().to_be_bytes());
    aad.extend_from_slice(&parameters.iterations().to_be_bytes());
    aad.extend_from_slice(&parameters.parallelism().to_be_bytes());
    aad.extend_from_slice(salt);
    aad.push(AEAD_ALGORITHM_XCHACHA20_POLY1305);
    aad
}

fn payload_associated_data(vault_id: VaultId, revision: u64, payload_length: usize) -> Vec<u8> {
    let mut aad = Vec::with_capacity(80);
    aad.extend_from_slice(PAYLOAD_AAD_CONTEXT);
    aad.extend_from_slice(&MAGIC);
    aad.extend_from_slice(&CONTAINER_VERSION.to_be_bytes());
    aad.extend_from_slice(&(HEADER_LENGTH as u32).to_be_bytes());
    aad.extend_from_slice(&vault_id.into_bytes());
    aad.extend_from_slice(&revision.to_be_bytes());
    aad.push(AEAD_ALGORITHM_XCHACHA20_POLY1305);
    aad.extend_from_slice(&(payload_length as u64).to_be_bytes());
    aad
}

fn encode_header(header: &HeaderV1) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(HEADER_LENGTH);
    encoded.extend_from_slice(&MAGIC);
    encoded.extend_from_slice(&CONTAINER_VERSION.to_be_bytes());
    encoded.extend_from_slice(&(HEADER_LENGTH as u32).to_be_bytes());
    encoded.extend_from_slice(&header.vault_id.into_bytes());
    encoded.extend_from_slice(&header.revision.to_be_bytes());
    encoded.push(KDF_ALGORITHM_ARGON2ID);
    encoded.extend_from_slice(&header.kdf_parameters.memory_kib().to_be_bytes());
    encoded.extend_from_slice(&header.kdf_parameters.iterations().to_be_bytes());
    encoded.extend_from_slice(&header.kdf_parameters.parallelism().to_be_bytes());
    encoded.extend_from_slice(&header.kdf_salt);
    encoded.push(AEAD_ALGORITHM_XCHACHA20_POLY1305);
    encoded.extend_from_slice(header.wrapped_root.nonce());
    encoded.extend_from_slice(header.wrapped_root.ciphertext());
    encoded.extend_from_slice(header.wrapped_root.tag());
    encoded.push(AEAD_ALGORITHM_XCHACHA20_POLY1305);
    encoded.extend_from_slice(&header.payload_nonce);
    encoded.extend_from_slice(&(header.payload_length as u64).to_be_bytes());
    debug_assert_eq!(encoded.len(), HEADER_LENGTH);
    encoded
}

fn parse_header(container: &[u8]) -> Result<HeaderV1, VaultFormatError> {
    if container.len() < HEADER_LENGTH + XCHACHA20_TAG_LENGTH {
        return Err(VaultFormatError::Truncated);
    }
    let mut reader = HeaderReader::new(&container[..HEADER_LENGTH]);
    if reader.take::<8>()? != MAGIC {
        return Err(VaultFormatError::InvalidMagic);
    }
    if reader.u16()? != CONTAINER_VERSION {
        return Err(VaultFormatError::UnsupportedVersion);
    }
    if reader.u32()? as usize != HEADER_LENGTH {
        return Err(VaultFormatError::InvalidHeaderLength);
    }
    let vault_id = VaultId::from_bytes(reader.take::<16>()?);
    if vault_id.is_zero() {
        return Err(VaultFormatError::InvalidVaultId);
    }
    let revision = reader.u64()?;
    if revision == 0 {
        return Err(VaultFormatError::InvalidRevision);
    }
    if reader.u8()? != KDF_ALGORITHM_ARGON2ID {
        return Err(VaultFormatError::UnsupportedAlgorithm);
    }
    let kdf_parameters = KdfParameters::new(reader.u32()?, reader.u32()?, reader.u32()?)
        .map_err(VaultFormatError::InvalidKdfParameters)?;
    let kdf_salt = reader.take::<ARGON2_SALT_LENGTH>()?;
    if reader.u8()? != AEAD_ALGORITHM_XCHACHA20_POLY1305 {
        return Err(VaultFormatError::UnsupportedAlgorithm);
    }
    let root_nonce = reader.take::<XCHACHA20_NONCE_LENGTH>()?;
    let root_ciphertext = reader.take::<32>()?.to_vec();
    let root_tag = reader.take::<XCHACHA20_TAG_LENGTH>()?;
    if reader.u8()? != AEAD_ALGORITHM_XCHACHA20_POLY1305 {
        return Err(VaultFormatError::UnsupportedAlgorithm);
    }
    let payload_nonce = reader.take::<XCHACHA20_NONCE_LENGTH>()?;
    let payload_length =
        usize::try_from(reader.u64()?).map_err(|_| VaultFormatError::PayloadTooLarge)?;
    if payload_length > MAX_ENCRYPTED_PAYLOAD_LENGTH {
        return Err(VaultFormatError::PayloadTooLarge);
    }
    if !reader.is_finished() {
        return Err(VaultFormatError::InvalidHeaderLength);
    }
    Ok(HeaderV1 {
        vault_id,
        revision,
        kdf_parameters,
        kdf_salt,
        wrapped_root: AeadBlob::from_parts(root_nonce, root_ciphertext, root_tag),
        payload_nonce,
        payload_length,
    })
}

#[cfg(test)]
pub(crate) fn validate_header_for_adversarial_test(
    container: &[u8],
) -> Result<(), VaultFormatError> {
    parse_header(container).map(|_| ())
}

struct HeaderReader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> HeaderReader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn take<const LENGTH: usize>(&mut self) -> Result<[u8; LENGTH], VaultFormatError> {
        let end = self
            .offset
            .checked_add(LENGTH)
            .ok_or(VaultFormatError::Truncated)?;
        let bytes = self
            .bytes
            .get(self.offset..end)
            .ok_or(VaultFormatError::Truncated)?;
        self.offset = end;
        bytes.try_into().map_err(|_| VaultFormatError::Truncated)
    }

    fn u8(&mut self) -> Result<u8, VaultFormatError> {
        Ok(self.take::<1>()?[0])
    }

    fn u16(&mut self) -> Result<u16, VaultFormatError> {
        Ok(u16::from_be_bytes(self.take()?))
    }

    fn u32(&mut self) -> Result<u32, VaultFormatError> {
        Ok(u32::from_be_bytes(self.take()?))
    }

    fn u64(&mut self) -> Result<u64, VaultFormatError> {
        Ok(u64::from_be_bytes(self.take()?))
    }

    const fn is_finished(&self) -> bool {
        self.offset == self.bytes.len()
    }
}

#[cfg(test)]
mod tests {
    use mmp_crypto::{KDF_MIN_ITERATIONS, KDF_MIN_MEMORY_KIB, KdfParameters, SecretBytes};
    use mmp_domain::{CryptographicRandomError, CryptographicRandomSource};

    use super::{
        HEADER_LENGTH, VaultFormatError, create_vault_v1, open_vault_v1, replace_vault_payload_v1,
        rewrap_master_password_v1,
    };

    struct SyntheticRandom(u8);
    struct FailingRandom;

    impl CryptographicRandomSource for SyntheticRandom {
        fn fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), CryptographicRandomError> {
            destination.fill(self.0);
            self.0 = self.0.wrapping_add(1);
            Ok(())
        }
    }

    impl CryptographicRandomSource for FailingRandom {
        fn fill_bytes(&mut self, _destination: &mut [u8]) -> Result<(), CryptographicRandomError> {
            Err(CryptographicRandomError::SourceUnavailable)
        }
    }

    fn minimum_parameters() -> KdfParameters {
        KdfParameters::new(KDF_MIN_MEMORY_KIB, KDF_MIN_ITERATIONS, 1)
            .unwrap_or_else(|error| panic!("test KDF parameters rejected: {error:?}"))
    }

    fn fixture() -> (Vec<u8>, SecretBytes) {
        let password =
            SecretBytes::from_utf8("correct horse battery staple — synthetic".to_owned());
        let payload = SecretBytes::from_utf8("{\"schema\":1,\"entries\":[]}".to_owned());
        let mut random = SyntheticRandom(0x10);
        let container = create_vault_v1(&password, &payload, minimum_parameters(), &mut random)
            .unwrap_or_else(|error| panic!("fixture creation failed: {error:?}"));
        (container, password)
    }

    #[test]
    fn synthetic_vault_round_trip_authenticates_payload_and_root_key() {
        let (container, password) = fixture();
        let opened = open_vault_v1(&container, &password)
            .unwrap_or_else(|error| panic!("fixture open failed: {error:?}"));

        assert_eq!(opened.revision(), 1);
        assert_eq!(
            opened.payload().expose_secret(),
            b"{\"schema\":1,\"entries\":[]}"
        );
        assert_eq!(opened.root_key().expose_secret(), &[0x12; 32]);
    }

    #[test]
    fn wrong_password_and_tampering_are_indistinguishable_crypto_failures() {
        let (container, password) = fixture();
        let wrong = SecretBytes::from_utf8("wrong synthetic password".to_owned());
        assert_eq!(
            open_vault_v1(&container, &wrong).map(|_| ()),
            Err(VaultFormatError::CryptographicFailure)
        );

        let mut changed_vault_id = container.clone();
        changed_vault_id[14] ^= 1;
        assert_eq!(
            open_vault_v1(&changed_vault_id, &password).map(|_| ()),
            Err(VaultFormatError::CryptographicFailure)
        );

        let mut changed_revision = container.clone();
        changed_revision[30] ^= 1;
        assert_eq!(
            open_vault_v1(&changed_revision, &password).map(|_| ()),
            Err(VaultFormatError::CryptographicFailure)
        );

        let mut changed_payload = container;
        changed_payload[HEADER_LENGTH] ^= 1;
        assert_eq!(
            open_vault_v1(&changed_payload, &password).map(|_| ()),
            Err(VaultFormatError::CryptographicFailure)
        );
    }

    #[test]
    fn strict_parser_rejects_truncation_trailing_bytes_and_weak_kdf() {
        let (container, password) = fixture();
        assert_eq!(
            open_vault_v1(&container[..HEADER_LENGTH - 1], &password).map(|_| ()),
            Err(VaultFormatError::Truncated)
        );

        let mut trailing = container.clone();
        trailing.push(0);
        assert_eq!(
            open_vault_v1(&trailing, &password).map(|_| ()),
            Err(VaultFormatError::LengthMismatch)
        );

        let mut weak_kdf = container.clone();
        weak_kdf[39..43].copy_from_slice(&0_u32.to_be_bytes());
        assert!(matches!(
            open_vault_v1(&weak_kdf, &password),
            Err(VaultFormatError::InvalidKdfParameters(_))
        ));

        let mut zero_vault_id = container.clone();
        zero_vault_id[14..30].fill(0);
        assert_eq!(
            open_vault_v1(&zero_vault_id, &password).map(|_| ()),
            Err(VaultFormatError::InvalidVaultId)
        );

        let mut zero_revision = container;
        zero_revision[30..38].fill(0);
        assert_eq!(
            open_vault_v1(&zero_revision, &password).map(|_| ()),
            Err(VaultFormatError::InvalidRevision)
        );
    }

    #[test]
    fn master_password_rewrap_preserves_root_identity_and_payload_bytes() {
        let (container, old_password) = fixture();
        let new_password = SecretBytes::from_utf8("new synthetic master password".to_owned());
        let before = open_vault_v1(&container, &old_password)
            .unwrap_or_else(|error| panic!("fixture open failed: {error:?}"));
        let mut random = SyntheticRandom(0x71);

        let rewrapped = rewrap_master_password_v1(
            &container,
            &old_password,
            &new_password,
            minimum_parameters(),
            &mut random,
        )
        .unwrap_or_else(|error| panic!("master password rewrap failed: {error:?}"));

        assert_eq!(&rewrapped[HEADER_LENGTH..], &container[HEADER_LENGTH..]);
        assert_eq!(
            open_vault_v1(&rewrapped, &old_password).map(|_| ()),
            Err(VaultFormatError::CryptographicFailure)
        );
        let after = open_vault_v1(&rewrapped, &new_password)
            .unwrap_or_else(|error| panic!("rewrapped vault open failed: {error:?}"));
        assert_eq!(after.vault_id(), before.vault_id());
        assert_eq!(after.revision(), before.revision());
        assert_eq!(
            after.root_key().expose_secret(),
            before.root_key().expose_secret()
        );
        assert_eq!(
            after.payload().expose_secret(),
            before.payload().expose_secret()
        );
    }

    #[test]
    fn master_password_rewrap_rejects_tampering_and_random_failure() {
        let (container, old_password) = fixture();
        let new_password = SecretBytes::from_utf8("new synthetic master password".to_owned());
        let mut tampered = container.clone();
        tampered[HEADER_LENGTH] ^= 1;

        assert_eq!(
            rewrap_master_password_v1(
                &tampered,
                &old_password,
                &new_password,
                minimum_parameters(),
                &mut SyntheticRandom(0x71),
            ),
            Err(VaultFormatError::CryptographicFailure)
        );
        assert_eq!(
            rewrap_master_password_v1(
                &container,
                &old_password,
                &new_password,
                minimum_parameters(),
                &mut FailingRandom,
            ),
            Err(VaultFormatError::RandomSourceFailed)
        );
    }

    #[test]
    fn payload_replacement_increments_revision_and_preserves_root_wrap() {
        let (container, password) = fixture();
        let before = open_vault_v1(&container, &password)
            .unwrap_or_else(|error| panic!("fixture open failed: {error:?}"));
        let replacement = SecretBytes::from_utf8("new canonical synthetic payload".to_owned());
        let updated = replace_vault_payload_v1(
            &container,
            &password,
            &replacement,
            &mut SyntheticRandom(0x91),
        )
        .unwrap_or_else(|error| panic!("payload replacement failed: {error:?}"));
        let after = open_vault_v1(&updated, &password)
            .unwrap_or_else(|error| panic!("updated vault open failed: {error:?}"));

        assert_eq!(after.vault_id(), before.vault_id());
        assert_eq!(after.revision(), before.revision() + 1);
        assert_eq!(
            after.root_key().expose_secret(),
            before.root_key().expose_secret()
        );
        assert_eq!(after.payload().expose_secret(), replacement.expose_secret());
        assert_eq!(&updated[38..141], &container[38..141]);
        assert_ne!(&updated[141..], &container[141..]);
    }
}
