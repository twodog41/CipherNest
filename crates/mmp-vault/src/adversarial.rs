//! Deterministic, dependency-free adversarial parser corpus used by the normal CI test job.
//!
//! This is not a replacement for coverage-guided libFuzzer/AFL runs. It keeps the repository's
//! offline gate intact while continuously exercising truncation, bit mutation, length bombs,
//! unknown discriminators, and bounded pseudorandom inputs on every supported toolchain.

use mmp_crypto::{
    AeadBlob, KDF_MIN_ITERATIONS, KDF_MIN_MEMORY_KIB, KdfParameters, SecretBytes, SecretKey,
};
use mmp_domain::{
    AuditEventId, CryptographicRandomError, CryptographicRandomSource, EntryId, HistoryId,
};

use crate::codec::validate_header_for_adversarial_test;
use crate::{
    AuditChangedFieldsV1, AuditEventTypeV1, CONTAINER_VERSION, EncryptedEntryV1,
    EncryptedHistoryV1, EntryProtectionDescriptorV1, EntrySecretFormatError, EntrySecretV1,
    HEADER_LENGTH, HistoryReasonV1, MAX_AUDIT_EVENT_COUNT, MAX_ENCRYPTED_PAYLOAD_LENGTH,
    MAX_ENTRY_COUNT, PAYLOAD_MAGIC, PayloadFormatError, SecondaryPasswordDescriptorV1,
    VaultFormatError, VaultPayloadV1, create_next_audit_event_v1, create_vault_v1,
    decode_entry_secret_v1, decode_payload_v1, encode_entry_secret_v1, encode_payload_v1,
    open_vault_v1,
};

const CONTAINER_PAYLOAD_LENGTH_OFFSET: usize = HEADER_LENGTH - 8;
const ROOT_CIPHERTEXT_OFFSET: usize = 92;
const PAYLOAD_ENTRY_COUNT_OFFSET: usize = 27;
const EMPTY_PAYLOAD_AUDIT_COUNT_OFFSET: usize = 31;

struct SyntheticRandom(u8);

impl CryptographicRandomSource for SyntheticRandom {
    fn fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), CryptographicRandomError> {
        destination.fill(self.0);
        self.0 = self.0.wrapping_add(1);
        Ok(())
    }
}

struct DeterministicBytes(u64);

impl DeterministicBytes {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        let mut value = self.0;
        value ^= value << 13;
        value ^= value >> 7;
        value ^= value << 17;
        self.0 = value;
        value
    }

    fn bounded(&mut self, upper_exclusive: usize) -> usize {
        if upper_exclusive == 0 {
            return 0;
        }
        (self.next_u64() as usize) % upper_exclusive
    }

    fn fill(&mut self, bytes: &mut [u8]) {
        for byte in bytes {
            *byte = self.next_u64() as u8;
        }
    }
}

fn minimum_parameters() -> KdfParameters {
    KdfParameters::new(KDF_MIN_MEMORY_KIB, KDF_MIN_ITERATIONS, 1)
        .unwrap_or_else(|error| panic!("hard-coded adversarial KDF rejected: {error:?}"))
}

fn blob(seed: u8, ciphertext_length: usize) -> AeadBlob {
    AeadBlob::from_parts(
        [seed; 24],
        vec![seed.wrapping_add(1); ciphertext_length],
        [seed.wrapping_add(2); 16],
    )
}

fn complex_payload_bytes() -> Vec<u8> {
    let protected = SecondaryPasswordDescriptorV1::new(
        "public synthetic hint".to_owned(),
        minimum_parameters(),
        [0x61; 16],
    )
    .unwrap_or_else(|error| panic!("adversarial descriptor rejected: {error:?}"));
    let history = vec![
        EncryptedHistoryV1::new(
            HistoryId::from_u128(1),
            1_700_000_000_010,
            HistoryReasonV1::ManualChange,
            blob(0x31, 23),
        )
        .unwrap_or_else(|error| panic!("adversarial history rejected: {error:?}")),
        EncryptedHistoryV1::new(
            HistoryId::from_u128(2),
            1_700_000_000_020,
            HistoryReasonV1::GeneratedReplacement,
            blob(0x32, 29),
        )
        .unwrap_or_else(|error| panic!("adversarial history rejected: {error:?}")),
    ];
    let entries = vec![
        EncryptedEntryV1::new(
            EntryId::from_u128(7),
            1_700_000_000_000,
            1_700_000_000_100,
            "受保护的虚构项目".to_owned(),
            "synthetic-user".to_owned(),
            "https://example.invalid/adversarial".to_owned(),
            "public synthetic notes".to_owned(),
            vec!["work".to_owned(), "fixture".to_owned()],
            EntryProtectionDescriptorV1::SecondaryPassword(protected),
            blob(0x41, 32),
            blob(0x42, 37),
            history,
        )
        .unwrap_or_else(|error| panic!("protected adversarial entry rejected: {error:?}")),
        EncryptedEntryV1::new(
            EntryId::from_u128(2),
            1_700_000_000_200,
            1_700_000_000_300,
            "standard synthetic entry".to_owned(),
            String::new(),
            String::new(),
            String::new(),
            Vec::new(),
            EntryProtectionDescriptorV1::Standard,
            blob(0x51, 32),
            blob(0x52, 11),
            Vec::new(),
        )
        .unwrap_or_else(|error| panic!("standard adversarial entry rejected: {error:?}")),
    ];
    let audit_key = SecretKey::from_bytes([0x71; 32]);
    let first = create_next_audit_event_v1(
        &audit_key,
        None,
        AuditEventId::from_u128(1),
        1_700_000_000_001,
        AuditEventTypeV1::MasterPasswordChanged,
        None,
        None,
        AuditChangedFieldsV1::MASTER_PASSWORD,
    )
    .unwrap_or_else(|error| panic!("first adversarial audit event rejected: {error:?}"));
    let second = create_next_audit_event_v1(
        &audit_key,
        Some(&first),
        AuditEventId::from_u128(2),
        1_700_000_000_002,
        AuditEventTypeV1::EntryModified,
        Some(EntryId::from_u128(7)),
        Some("受保护的虚构项目".to_owned()),
        AuditChangedFieldsV1::PASSWORD.union(AuditChangedFieldsV1::HISTORY),
    )
    .unwrap_or_else(|error| panic!("second adversarial audit event rejected: {error:?}"));
    let payload = VaultPayloadV1::with_audit_events(entries, vec![first, second])
        .unwrap_or_else(|error| panic!("adversarial payload rejected: {error:?}"));
    encode_payload_v1(&payload)
        .unwrap_or_else(|error| panic!("adversarial payload encoding failed: {error:?}"))
}

fn exercise_payload(input: &[u8], case: usize) {
    if let Ok(decoded) = decode_payload_v1(input) {
        let canonical = encode_payload_v1(&decoded).unwrap_or_else(|error| {
            panic!("accepted payload case {case} would not encode: {error:?}")
        });
        assert_eq!(
            canonical, input,
            "payload case {case} was accepted noncanonically"
        );
    }
}

fn exercise_entry_secret(input: Vec<u8>, case: usize) {
    let encoded = SecretBytes::new(input);
    if let Ok(decoded) = decode_entry_secret_v1(&encoded) {
        let canonical = encode_entry_secret_v1(&decoded).unwrap_or_else(|error| {
            panic!("accepted secret case {case} would not encode: {error:?}")
        });
        assert_eq!(
            canonical.expose_secret(),
            encoded.expose_secret(),
            "entry-secret case {case} was accepted noncanonically"
        );
    }
}

#[test]
fn canonical_payload_survives_truncation_bitflip_and_bounded_random_corpus() {
    let valid = complex_payload_bytes();
    let decoded = decode_payload_v1(&valid)
        .unwrap_or_else(|error| panic!("valid adversarial payload failed: {error:?}"));
    assert_eq!(
        encode_payload_v1(&decoded)
            .unwrap_or_else(|error| panic!("valid payload re-encode failed: {error:?}")),
        valid
    );

    for end in 0..valid.len() {
        assert!(
            decode_payload_v1(&valid[..end]).is_err(),
            "truncated payload unexpectedly succeeded at {end}"
        );
    }
    let mut case = 0_usize;
    for index in 0..valid.len() {
        for bit in 0..8 {
            let mut mutation = valid.clone();
            mutation[index] ^= 1 << bit;
            exercise_payload(&mutation, case);
            case += 1;
        }
    }
    for suffix_length in 1..=32 {
        let mut trailing = valid.clone();
        trailing.extend(std::iter::repeat_n(0xa5, suffix_length));
        assert_eq!(
            decode_payload_v1(&trailing).map(|_| ()),
            Err(PayloadFormatError::LengthMismatch)
        );
    }

    let mut bytes = DeterministicBytes::new(0xd1b5_4a32_d192_ed03);
    for random_case in 0..4_096 {
        let length = bytes.bounded(4_097);
        let mut input = vec![0_u8; length];
        bytes.fill(&mut input);
        if random_case % 2 == 0 {
            let prefix_length = input.len().min(valid.len()).min(bytes.bounded(96));
            input[..prefix_length].copy_from_slice(&valid[..prefix_length]);
        }
        exercise_payload(&input, case + random_case);
    }
}

#[test]
fn payload_collection_and_length_bombs_fail_before_allocation() {
    let oversized = vec![0_u8; MAX_ENCRYPTED_PAYLOAD_LENGTH + 1];
    assert_eq!(
        decode_payload_v1(&oversized).map(|_| ()),
        Err(PayloadFormatError::PayloadTooLarge)
    );
    drop(oversized);

    let empty = VaultPayloadV1::new(Vec::new())
        .and_then(|payload| encode_payload_v1(&payload))
        .unwrap_or_else(|error| panic!("empty adversarial payload failed: {error:?}"));
    assert_eq!(&empty[..PAYLOAD_MAGIC.len()], &PAYLOAD_MAGIC);

    let mut excessive_entries = empty.clone();
    excessive_entries[PAYLOAD_ENTRY_COUNT_OFFSET..PAYLOAD_ENTRY_COUNT_OFFSET + 4]
        .copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(
        decode_payload_v1(&excessive_entries).map(|_| ()),
        Err(PayloadFormatError::TooManyEntries)
    );

    let mut impossible_entries = empty.clone();
    impossible_entries[PAYLOAD_ENTRY_COUNT_OFFSET..PAYLOAD_ENTRY_COUNT_OFFSET + 4]
        .copy_from_slice(&(MAX_ENTRY_COUNT as u32).to_be_bytes());
    assert_eq!(
        decode_payload_v1(&impossible_entries).map(|_| ()),
        Err(PayloadFormatError::LengthMismatch)
    );

    let mut excessive_audit = empty;
    excessive_audit[EMPTY_PAYLOAD_AUDIT_COUNT_OFFSET..EMPTY_PAYLOAD_AUDIT_COUNT_OFFSET + 4]
        .copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(
        decode_payload_v1(&excessive_audit).map(|_| ()),
        Err(PayloadFormatError::TooManyAuditEvents)
    );
    assert!(MAX_AUDIT_EVENT_COUNT < u32::MAX as usize);
}

#[test]
fn entry_secret_parser_survives_mutation_and_rejects_length_bombs() {
    let secret = EntrySecretV1::new(
        SecretBytes::from_utf8("虚构当前密码🔐".to_owned()),
        Some(SecretBytes::from_utf8("public pending password".to_owned())),
    )
    .unwrap_or_else(|error| panic!("adversarial entry secret rejected: {error:?}"));
    let valid = encode_entry_secret_v1(&secret)
        .unwrap_or_else(|error| panic!("adversarial secret encoding failed: {error:?}"));
    let valid_bytes = valid.expose_secret();
    for end in 0..valid_bytes.len() {
        assert!(
            decode_entry_secret_v1(&SecretBytes::new(valid_bytes[..end].to_vec())).is_err(),
            "truncated entry secret unexpectedly succeeded at {end}"
        );
    }
    let mut case = 0_usize;
    for index in 0..valid_bytes.len() {
        for bit in 0..8 {
            let mut mutation = valid_bytes.to_vec();
            mutation[index] ^= 1 << bit;
            exercise_entry_secret(mutation, case);
            case += 1;
        }
    }
    let mut length_bomb = valid_bytes.to_vec();
    length_bomb[10..14].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(
        decode_entry_secret_v1(&SecretBytes::new(length_bomb)).map(|_| ()),
        Err(EntrySecretFormatError::PasswordTooLong)
    );

    let mut bytes = DeterministicBytes::new(0xa409_3822_299f_31d0);
    for random_case in 0..4_096 {
        let length = bytes.bounded(513);
        let mut input = vec![0_u8; length];
        bytes.fill(&mut input);
        if random_case % 2 == 0 {
            let prefix_length = input.len().min(valid_bytes.len()).min(bytes.bounded(32));
            input[..prefix_length].copy_from_slice(&valid_bytes[..prefix_length]);
        }
        exercise_entry_secret(input, case + random_case);
    }
}

#[test]
fn vault_header_and_outer_length_mutations_are_bounded_before_argon2() {
    let password = SecretBytes::from_utf8("public adversarial master password".to_owned());
    let payload = SecretBytes::from_utf8("public adversarial payload".to_owned());
    let valid = create_vault_v1(
        &password,
        &payload,
        minimum_parameters(),
        &mut SyntheticRandom(0x11),
    )
    .unwrap_or_else(|error| panic!("adversarial container creation failed: {error:?}"));
    assert_eq!(u16::from_be_bytes([valid[8], valid[9]]), CONTAINER_VERSION);

    for end in 0..HEADER_LENGTH + 16 {
        assert_eq!(
            validate_header_for_adversarial_test(&valid[..end]),
            Err(VaultFormatError::Truncated),
            "container truncation returned an unexpected result at {end}"
        );
    }
    let mut case = 0_usize;
    for index in 0..HEADER_LENGTH {
        for bit in 0..8 {
            let mut mutation = valid.clone();
            mutation[index] ^= 1 << bit;
            let _result = validate_header_for_adversarial_test(&mutation);
            case += 1;
        }
    }

    let mut length_bomb = valid.clone();
    length_bomb[CONTAINER_PAYLOAD_LENGTH_OFFSET..HEADER_LENGTH]
        .copy_from_slice(&u64::MAX.to_be_bytes());
    assert_eq!(
        open_vault_v1(&length_bomb, &password).map(|_| ()),
        Err(VaultFormatError::PayloadTooLarge)
    );
    let mut inconsistent_length = valid.clone();
    inconsistent_length[CONTAINER_PAYLOAD_LENGTH_OFFSET..HEADER_LENGTH]
        .copy_from_slice(&1_u64.to_be_bytes());
    assert_eq!(
        open_vault_v1(&inconsistent_length, &password).map(|_| ()),
        Err(VaultFormatError::LengthMismatch)
    );

    let mut bytes = DeterministicBytes::new(0x082e_fa98_ec4e_6c89);
    for _ in 0..4_096 {
        let length = bytes.bounded(513);
        let mut input = vec![0_u8; length];
        bytes.fill(&mut input);
        let _result = validate_header_for_adversarial_test(&input);
    }
    assert_eq!(case, HEADER_LENGTH * 8);

    let mut authenticated_tamper = valid;
    authenticated_tamper[ROOT_CIPHERTEXT_OFFSET] ^= 1;
    assert_eq!(
        open_vault_v1(&authenticated_tamper, &password).map(|_| ()),
        Err(VaultFormatError::CryptographicFailure)
    );
}
