use core::ptr::null_mut;

use mmp_domain::{
    CryptographicRandomError, CryptographicRandomSource, LeaseId, OpaqueIdGenerationError,
    OpaqueIdSource, SessionId,
};
use windows_sys::Win32::Foundation::STATUS_SUCCESS;
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
};

/// Windows CNG-backed generator for session and authorization-lease identifiers.
///
/// It uses `BCryptGenRandom` with `BCRYPT_USE_SYSTEM_PREFERRED_RNG`. Failure is returned to the
/// state machine; there is deliberately no weak fallback.
#[derive(Clone, Copy, Debug, Default)]
pub struct WindowsCngIdSource;

/// Windows CNG-backed byte source for keys, salts, nonces, and password generation.
#[derive(Clone, Copy, Debug, Default)]
pub struct WindowsCngRandomSource;

impl CryptographicRandomSource for WindowsCngRandomSource {
    fn fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), CryptographicRandomError> {
        let length = u32::try_from(destination.len())
            .map_err(|_| CryptographicRandomError::RequestTooLarge)?;
        // SAFETY: `destination` is a valid writable buffer and `length` is its checked u32 length.
        // A null algorithm handle is required with BCRYPT_USE_SYSTEM_PREFERRED_RNG.
        let status = unsafe {
            BCryptGenRandom(
                null_mut(),
                destination.as_mut_ptr(),
                length,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status == STATUS_SUCCESS {
            Ok(())
        } else {
            Err(CryptographicRandomError::SourceUnavailable)
        }
    }
}

impl OpaqueIdSource for WindowsCngIdSource {
    fn next_session_id(&mut self) -> Result<SessionId, OpaqueIdGenerationError> {
        let mut bytes = [0_u8; 16];
        WindowsCngRandomSource
            .fill_bytes(&mut bytes)
            .map_err(|_| OpaqueIdGenerationError::SourceUnavailable)?;
        Ok(SessionId::from_bytes(bytes))
    }

    fn next_lease_id(&mut self) -> Result<LeaseId, OpaqueIdGenerationError> {
        let mut bytes = [0_u8; 16];
        WindowsCngRandomSource
            .fill_bytes(&mut bytes)
            .map_err(|_| OpaqueIdGenerationError::SourceUnavailable)?;
        Ok(LeaseId::from_bytes(bytes))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use mmp_domain::{CryptographicRandomSource, OpaqueIdSource};

    use super::{WindowsCngIdSource, WindowsCngRandomSource};

    #[test]
    fn cng_generates_nonzero_distinct_ids() {
        let mut source = WindowsCngIdSource;
        let mut observed = HashSet::new();

        for _ in 0..64 {
            let id = match source.next_lease_id() {
                Ok(id) => id,
                Err(error) => panic!("Windows CNG failed during smoke test: {error:?}"),
            };
            assert!(!id.is_zero());
            assert!(observed.insert(id.into_bytes()));
        }
    }

    #[test]
    fn cng_fills_cryptographic_buffers() {
        let mut source = WindowsCngRandomSource;
        let mut first = [0_u8; 64];
        let mut second = [0_u8; 64];

        assert_eq!(source.fill_bytes(&mut first), Ok(()));
        assert_eq!(source.fill_bytes(&mut second), Ok(()));
        assert_ne!(first, [0_u8; 64]);
        assert_ne!(first, second);
    }
}
