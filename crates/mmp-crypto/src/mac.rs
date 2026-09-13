use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

use crate::{CryptoError, SecretKey};

const AUDIT_EVENT_MAC_CONTEXT: &[u8] = b"CipherNest audit event MAC v1";
const KEY_EQUALITY_CONTEXT: &[u8] = b"CipherNest secret key equality v1";
const CLIPBOARD_CONTENT_MAC_CONTEXT: &[u8] = b"CipherNest clipboard content MAC v1";

type HmacSha256 = Hmac<Sha256>;

/// Computes an unkeyed SHA-256 digest for public content binding.
#[must_use]
pub fn sha256_digest(content: &[u8]) -> [u8; 32] {
    Sha256::digest(content).into()
}

/// Computes a domain-separated HMAC-SHA-256 for one canonical audit-event body.
pub fn compute_audit_event_mac(
    audit_key: &SecretKey,
    canonical_event_body: &[u8],
) -> Result<[u8; 32], CryptoError> {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(audit_key.expose_secret())
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    mac.update(AUDIT_EVENT_MAC_CONTEXT);
    mac.update(&(canonical_event_body.len() as u64).to_be_bytes());
    mac.update(canonical_event_body);
    Ok(mac.finalize().into_bytes().into())
}

/// Verifies an audit-event MAC in constant time through the HMAC implementation.
pub fn verify_audit_event_mac(
    audit_key: &SecretKey,
    canonical_event_body: &[u8],
    expected_mac: &[u8; 32],
) -> Result<(), CryptoError> {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(audit_key.expose_secret())
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    mac.update(AUDIT_EVENT_MAC_CONTEXT);
    mac.update(&(canonical_event_body.len() as u64).to_be_bytes());
    mac.update(canonical_event_body);
    mac.verify_slice(expected_mac)
        .map_err(|_| CryptoError::AuthenticationFailed)
}

/// Computes a keyed, domain-separated fingerprint of clipboard text bytes.
///
/// The random key must remain in the short-lived clipboard controller and must never be placed on
/// the clipboard. This avoids retaining the plaintext merely to decide whether a later clear is
/// still safe.
pub fn compute_clipboard_content_mac(
    fingerprint_key: &SecretKey,
    content: &[u8],
) -> Result<[u8; 32], CryptoError> {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(fingerprint_key.expose_secret())
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    mac.update(CLIPBOARD_CONTENT_MAC_CONTEXT);
    mac.update(&(content.len() as u64).to_be_bytes());
    mac.update(content);
    Ok(mac.finalize().into_bytes().into())
}

/// Verifies a clipboard-text fingerprint in constant time through the HMAC implementation.
pub fn verify_clipboard_content_mac(
    fingerprint_key: &SecretKey,
    content: &[u8],
    expected_mac: &[u8; 32],
) -> Result<(), CryptoError> {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(fingerprint_key.expose_secret())
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    mac.update(CLIPBOARD_CONTENT_MAC_CONTEXT);
    mac.update(&(content.len() as u64).to_be_bytes());
    mac.update(content);
    mac.verify_slice(expected_mac)
        .map_err(|_| CryptoError::AuthenticationFailed)
}

/// Compares two secret keys without exposing an ordinary early-exit byte comparison.
///
/// Each key authenticates one fixed, domain-separated challenge and the HMAC implementation
/// performs the final tag comparison in constant time. This reveals only the equality result.
pub fn secret_keys_match(left: &SecretKey, right: &SecretKey) -> Result<bool, CryptoError> {
    let mut left_mac = <HmacSha256 as KeyInit>::new_from_slice(left.expose_secret())
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    left_mac.update(KEY_EQUALITY_CONTEXT);
    let tag = left_mac.finalize().into_bytes();

    let mut right_mac = <HmacSha256 as KeyInit>::new_from_slice(right.expose_secret())
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    right_mac.update(KEY_EQUALITY_CONTEXT);
    Ok(right_mac.verify_slice(&tag).is_ok())
}

#[cfg(test)]
mod tests {
    use super::{
        compute_audit_event_mac, compute_clipboard_content_mac, secret_keys_match,
        verify_audit_event_mac, verify_clipboard_content_mac,
    };
    use crate::{CryptoError, SecretKey};

    #[test]
    fn audit_mac_authenticates_key_body_and_expected_value() {
        let key = SecretKey::from_bytes([0x51; 32]);
        let wrong_key = SecretKey::from_bytes([0x52; 32]);
        let body = b"canonical password-free synthetic audit event";
        let event_mac = compute_audit_event_mac(&key, body)
            .unwrap_or_else(|error| panic!("audit MAC failed: {error:?}"));

        assert_eq!(verify_audit_event_mac(&key, body, &event_mac), Ok(()));
        assert_eq!(
            verify_audit_event_mac(&wrong_key, body, &event_mac),
            Err(CryptoError::AuthenticationFailed)
        );
        assert_eq!(
            verify_audit_event_mac(&key, b"changed body", &event_mac),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    #[test]
    fn secret_key_equality_reveals_only_match_or_mismatch() {
        let first = SecretKey::from_bytes([0x61; 32]);
        let same = SecretKey::from_bytes([0x61; 32]);
        let different = SecretKey::from_bytes([0x62; 32]);

        assert_eq!(secret_keys_match(&first, &same), Ok(true));
        assert_eq!(secret_keys_match(&first, &different), Ok(false));
    }

    #[test]
    fn clipboard_fingerprint_is_keyed_domain_separated_and_exact() {
        let key = SecretKey::from_bytes([0x71; 32]);
        let wrong_key = SecretKey::from_bytes([0x72; 32]);
        let content = b"public synthetic clipboard value";
        let tag = compute_clipboard_content_mac(&key, content)
            .unwrap_or_else(|error| panic!("clipboard MAC failed: {error:?}"));

        assert_eq!(verify_clipboard_content_mac(&key, content, &tag), Ok(()));
        assert_eq!(
            verify_clipboard_content_mac(&key, b"changed", &tag),
            Err(CryptoError::AuthenticationFailed)
        );
        assert_eq!(
            verify_clipboard_content_mac(&wrong_key, content, &tag),
            Err(CryptoError::AuthenticationFailed)
        );
        let audit_tag = compute_audit_event_mac(&key, content)
            .unwrap_or_else(|error| panic!("audit MAC failed: {error:?}"));
        assert_ne!(tag, audit_tag);
    }
}
