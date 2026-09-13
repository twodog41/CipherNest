use core::fmt;

use mmp_crypto::{KdfParameters, SecretBytes, derive_audit_key};
use mmp_domain::{AuditEventId, CryptographicRandomSource};

use crate::codec::open_vault_v1_with_authenticated_root;
use crate::{
    AuditChangedFieldsV1, AuditEventTypeV1, AuditLogError, OpenedVault, PayloadFormatError,
    VaultFormatError, VaultPayloadV1, create_next_audit_event_v1, create_vault_v1,
    decode_payload_v1, encode_payload_v1, open_vault_v1, replace_vault_payload_v1,
    rewrap_master_password_v1, verify_audit_chain_v1,
};

/// Failure while composing the outer container, canonical payload, and audit authentication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StructuredVaultError {
    /// The outer encrypted container failed strict parsing or authentication.
    Container(VaultFormatError),
    /// The authenticated plaintext is not a canonical payload v1.
    Payload(PayloadFormatError),
    /// The structurally valid audit chain failed linkage or HMAC verification.
    Audit(AuditLogError),
    /// The audit subkey could not be derived from the authenticated root key.
    CryptographicFailure,
    /// A new vault must start with an empty log because no root-derived audit key exists yet.
    InitialAuditMustBeEmpty,
}

/// Authenticated outer container paired with a canonical payload and verified audit chain.
pub struct OpenedStructuredVaultV1 {
    opened_vault: OpenedVault,
    payload: VaultPayloadV1,
}

impl OpenedStructuredVaultV1 {
    /// Authenticated outer container, including the root key for application-core use.
    #[must_use]
    pub const fn opened_vault(&self) -> &OpenedVault {
        &self.opened_vault
    }

    /// Strictly decoded payload whose audit chain has already been HMAC-verified.
    #[must_use]
    pub const fn payload(&self) -> &VaultPayloadV1 {
        &self.payload
    }

    pub(crate) fn into_parts(self) -> (OpenedVault, VaultPayloadV1) {
        (self.opened_vault, self.payload)
    }
}

impl fmt::Debug for OpenedStructuredVaultV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpenedStructuredVaultV1")
            .field("opened_vault", &"[REDACTED]")
            .field("payload", &"[REDACTED]")
            .finish()
    }
}

/// Creates an outer v1 container from a canonical payload.
pub fn create_structured_vault_v1<R>(
    master_password: &SecretBytes,
    payload: &VaultPayloadV1,
    kdf_parameters: KdfParameters,
    random: &mut R,
) -> Result<Vec<u8>, StructuredVaultError>
where
    R: CryptographicRandomSource,
{
    if !payload.audit_events().is_empty() {
        return Err(StructuredVaultError::InitialAuditMustBeEmpty);
    }
    let encoded = encode_payload_v1(payload).map_err(StructuredVaultError::Payload)?;
    create_vault_v1(
        master_password,
        &SecretBytes::new(encoded),
        kdf_parameters,
        random,
    )
    .map_err(StructuredVaultError::Container)
}

/// Authenticates and opens all three required layers: container, payload, and audit chain.
pub fn open_structured_vault_v1(
    container: &[u8],
    master_password: &SecretBytes,
) -> Result<OpenedStructuredVaultV1, StructuredVaultError> {
    let opened_vault =
        open_vault_v1(container, master_password).map_err(StructuredVaultError::Container)?;
    let payload = decode_payload_v1(opened_vault.payload().expose_secret())
        .map_err(StructuredVaultError::Payload)?;
    let audit_key = derive_audit_key(opened_vault.root_key(), opened_vault.vault_id())
        .map_err(|_| StructuredVaultError::CryptographicFailure)?;
    verify_audit_chain_v1(&audit_key, payload.audit_events())
        .map_err(StructuredVaultError::Audit)?;
    Ok(OpenedStructuredVaultV1 {
        opened_vault,
        payload,
    })
}

/// Authenticates a same-session container using a previously password-authenticated root context.
///
/// Immutable root-wrapping fields, the revision-bound payload AEAD, canonical payload encoding,
/// and the complete audit HMAC chain are all checked before a replacement context is returned.
pub fn open_structured_vault_with_authenticated_root_v1(
    container: &[u8],
    authenticated: &OpenedStructuredVaultV1,
) -> Result<OpenedStructuredVaultV1, StructuredVaultError> {
    let opened_vault =
        open_vault_v1_with_authenticated_root(container, authenticated.opened_vault())
            .map_err(StructuredVaultError::Container)?;
    let payload = decode_payload_v1(opened_vault.payload().expose_secret())
        .map_err(StructuredVaultError::Payload)?;
    let audit_key = derive_audit_key(opened_vault.root_key(), opened_vault.vault_id())
        .map_err(|_| StructuredVaultError::CryptographicFailure)?;
    verify_audit_chain_v1(&audit_key, payload.audit_events())
        .map_err(StructuredVaultError::Audit)?;
    Ok(OpenedStructuredVaultV1 {
        opened_vault,
        payload,
    })
}

/// Replaces a canonical structured payload at the next outer-container revision.
pub fn replace_structured_vault_payload_v1<R>(
    container: &[u8],
    master_password: &SecretBytes,
    new_payload: &VaultPayloadV1,
    random: &mut R,
) -> Result<Vec<u8>, StructuredVaultError>
where
    R: CryptographicRandomSource,
{
    // Refuse to update a container whose existing structured payload or audit chain is invalid.
    let opened = open_structured_vault_v1(container, master_password)?;
    let audit_key = derive_audit_key(
        opened.opened_vault().root_key(),
        opened.opened_vault().vault_id(),
    )
    .map_err(|_| StructuredVaultError::CryptographicFailure)?;
    verify_audit_chain_v1(&audit_key, new_payload.audit_events())
        .map_err(StructuredVaultError::Audit)?;
    let encoded = encode_payload_v1(new_payload).map_err(StructuredVaultError::Payload)?;
    replace_vault_payload_v1(
        container,
        master_password,
        &SecretBytes::new(encoded),
        random,
    )
    .map_err(StructuredVaultError::Container)
}

/// Builds a one-revision-newer candidate that appends a password-free audit event and rewraps the
/// unchanged root key under a new master password.
///
/// The returned bytes are not persisted. Commit them with the expected-revision recovery
/// transaction, passing the old password for the current file and the new password for this
/// candidate.
#[allow(clippy::too_many_arguments)]
pub fn prepare_master_password_change_v1<R>(
    container: &[u8],
    current_master_password: &SecretBytes,
    new_master_password: &SecretBytes,
    new_kdf_parameters: KdfParameters,
    audit_event_id: AuditEventId,
    timestamp_unix_millis: u64,
    random: &mut R,
) -> Result<Vec<u8>, StructuredVaultError>
where
    R: CryptographicRandomSource,
{
    let opened = open_structured_vault_v1(container, current_master_password)?;
    let audit_key = derive_audit_key(
        opened.opened_vault().root_key(),
        opened.opened_vault().vault_id(),
    )
    .map_err(|_| StructuredVaultError::CryptographicFailure)?;
    let (_opened_vault, payload) = (opened.opened_vault, opened.payload);
    let (settings, entries, mut audit_events) = payload.into_parts();
    let event = create_next_audit_event_v1(
        &audit_key,
        audit_events.last(),
        audit_event_id,
        timestamp_unix_millis,
        AuditEventTypeV1::MasterPasswordChanged,
        None,
        None,
        AuditChangedFieldsV1::MASTER_PASSWORD,
    )
    .map_err(StructuredVaultError::Audit)?;
    audit_events.push(event);
    let new_payload = VaultPayloadV1::with_settings(settings, entries, audit_events)
        .map_err(StructuredVaultError::Payload)?;
    let encoded = encode_payload_v1(&new_payload).map_err(StructuredVaultError::Payload)?;
    let revision_advanced = replace_vault_payload_v1(
        container,
        current_master_password,
        &SecretBytes::new(encoded),
        random,
    )
    .map_err(StructuredVaultError::Container)?;
    rewrap_master_password_v1(
        &revision_advanced,
        current_master_password,
        new_master_password,
        new_kdf_parameters,
        random,
    )
    .map_err(StructuredVaultError::Container)
}

#[cfg(test)]
mod tests {
    use mmp_crypto::{
        KDF_MIN_ITERATIONS, KDF_MIN_MEMORY_KIB, KdfParameters, SecretBytes, derive_audit_key,
    };
    use mmp_domain::{AuditEventId, CryptographicRandomError, CryptographicRandomSource};

    use super::{
        StructuredVaultError, create_structured_vault_v1, open_structured_vault_v1,
        prepare_master_password_change_v1, replace_structured_vault_payload_v1,
    };
    use crate::{
        AuditChangedFieldsV1, AuditEventTypeV1, AuditLogError, VaultPayloadV1,
        create_next_audit_event_v1, encode_payload_v1, replace_vault_payload_v1,
    };

    struct SyntheticRandom(u8);

    impl CryptographicRandomSource for SyntheticRandom {
        fn fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), CryptographicRandomError> {
            destination.fill(self.0);
            self.0 = self.0.wrapping_add(1);
            Ok(())
        }
    }

    fn minimum_parameters() -> KdfParameters {
        KdfParameters::new(KDF_MIN_MEMORY_KIB, KDF_MIN_ITERATIONS, 1)
            .unwrap_or_else(|error| panic!("test KDF parameters rejected: {error:?}"))
    }

    #[test]
    fn structured_open_requires_canonical_payload_and_authenticated_audit_chain() {
        let password = SecretBytes::from_utf8("public synthetic master password".to_owned());
        let empty_payload = VaultPayloadV1::new(Vec::new())
            .unwrap_or_else(|error| panic!("empty payload invalid: {error:?}"));
        let initial = create_structured_vault_v1(
            &password,
            &empty_payload,
            minimum_parameters(),
            &mut SyntheticRandom(0x31),
        )
        .unwrap_or_else(|error| panic!("structured vault creation failed: {error:?}"));
        let opened = open_structured_vault_v1(&initial, &password)
            .unwrap_or_else(|error| panic!("structured vault open failed: {error:?}"));
        let audit_key = derive_audit_key(
            opened.opened_vault().root_key(),
            opened.opened_vault().vault_id(),
        )
        .unwrap_or_else(|error| panic!("audit key derivation failed: {error:?}"));
        let event = create_next_audit_event_v1(
            &audit_key,
            None,
            AuditEventId::from_u128(1),
            1_700_000_000_001,
            AuditEventTypeV1::MasterPasswordChanged,
            None,
            None,
            AuditChangedFieldsV1::MASTER_PASSWORD,
        )
        .unwrap_or_else(|error| panic!("audit event creation failed: {error:?}"));
        let payload = VaultPayloadV1::with_audit_events(Vec::new(), vec![event])
            .unwrap_or_else(|error| panic!("audited payload invalid: {error:?}"));
        let updated = replace_structured_vault_payload_v1(
            &initial,
            &password,
            &payload,
            &mut SyntheticRandom(0x51),
        )
        .unwrap_or_else(|error| panic!("structured payload replacement failed: {error:?}"));
        let opened_updated = open_structured_vault_v1(&updated, &password)
            .unwrap_or_else(|error| panic!("updated structured vault open failed: {error:?}"));
        assert_eq!(opened_updated.opened_vault().revision(), 2);
        assert_eq!(opened_updated.payload().audit_events().len(), 1);

        let mut tampered_payload = encode_payload_v1(&payload)
            .unwrap_or_else(|error| panic!("payload encoding failed: {error:?}"));
        let last = tampered_payload
            .last_mut()
            .unwrap_or_else(|| panic!("encoded payload was empty"));
        *last ^= 1;
        let tampered_container = replace_vault_payload_v1(
            &updated,
            &password,
            &SecretBytes::new(tampered_payload),
            &mut SyntheticRandom(0x61),
        )
        .unwrap_or_else(|error| panic!("tampered fixture wrapping failed: {error:?}"));
        assert_eq!(
            open_structured_vault_v1(&tampered_container, &password).map(|_| ()),
            Err(StructuredVaultError::Audit(
                AuditLogError::AuthenticationFailed
            ))
        );
    }

    #[test]
    fn master_password_candidate_advances_revision_and_appends_only_password_free_audit() {
        let old_password = SecretBytes::from_utf8("old public synthetic password".to_owned());
        let new_password = SecretBytes::from_utf8("new public synthetic password".to_owned());
        let payload = VaultPayloadV1::new(Vec::new())
            .unwrap_or_else(|error| panic!("empty payload invalid: {error:?}"));
        let initial = create_structured_vault_v1(
            &old_password,
            &payload,
            minimum_parameters(),
            &mut SyntheticRandom(0x71),
        )
        .unwrap_or_else(|error| panic!("structured vault creation failed: {error:?}"));
        let before = open_structured_vault_v1(&initial, &old_password)
            .unwrap_or_else(|error| panic!("initial structured open failed: {error:?}"));
        let candidate = prepare_master_password_change_v1(
            &initial,
            &old_password,
            &new_password,
            minimum_parameters(),
            AuditEventId::from_u128(91),
            1_700_000_000_091,
            &mut SyntheticRandom(0x81),
        )
        .unwrap_or_else(|error| panic!("master password candidate failed: {error:?}"));

        assert!(matches!(
            open_structured_vault_v1(&candidate, &old_password),
            Err(StructuredVaultError::Container(
                crate::VaultFormatError::CryptographicFailure
            ))
        ));
        let after = open_structured_vault_v1(&candidate, &new_password)
            .unwrap_or_else(|error| panic!("new password did not open candidate: {error:?}"));
        assert_eq!(after.opened_vault().revision(), 2);
        assert_eq!(
            after.opened_vault().vault_id(),
            before.opened_vault().vault_id()
        );
        assert_eq!(
            after.opened_vault().root_key().expose_secret(),
            before.opened_vault().root_key().expose_secret()
        );
        assert_eq!(after.payload().audit_events().len(), 1);
        assert_eq!(
            after.payload().audit_events()[0].event_type(),
            AuditEventTypeV1::MasterPasswordChanged
        );
        assert_eq!(
            after.payload().audit_events()[0].changed_fields(),
            AuditChangedFieldsV1::MASTER_PASSWORD
        );
        assert_eq!(after.payload().audit_events()[0].entry_id(), None);
        assert_eq!(
            after.payload().audit_events()[0].entry_name_snapshot(),
            None
        );
    }
}
