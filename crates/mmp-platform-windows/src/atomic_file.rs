use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use mmp_domain::CryptographicRandomSource;
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, MOVEFILE_REPLACE_EXISTING,
    MOVEFILE_WRITE_THROUGH, MoveFileExW,
};

use crate::WindowsCngRandomSource;

const TEMPORARY_FILE_ATTEMPTS: usize = 8;
const TEMPORARY_RANDOM_LENGTH: usize = 16;

/// Failure from the Windows same-directory encrypted-container replacement boundary.
#[derive(Debug)]
pub enum AtomicFileError {
    /// The target must be explicit so a caller cannot accidentally save in an unknown directory.
    TargetMustBeAbsolute,
    /// The target path does not identify a file name.
    TargetHasNoFileName,
    /// The parent path could not be resolved to a stable absolute directory.
    ResolveParent(io::Error),
    /// The resolved parent is not a directory.
    ParentIsNotDirectory,
    /// The existing target is a directory.
    TargetIsDirectory,
    /// The existing target is a reparse point; following it would cross the validated boundary.
    TargetIsReparsePoint,
    /// Existing-target metadata could not be inspected.
    InspectTarget(io::Error),
    /// The requested existing target does not exist.
    TargetNotFound,
    /// A create-only operation found an existing target and refused to overwrite it.
    TargetAlreadyExists,
    /// Existing untrusted container bytes could not be read for authenticated conflict checking.
    ReadTarget(io::Error),
    /// The per-vault cooperative save lock could not be acquired.
    AcquireSaveLock(io::Error),
    /// The cooperative save-lock path is a reparse point and is rejected.
    SaveLockIsReparsePoint,
    /// The caller's authentication function rejected the proposed container.
    InputAuthenticationFailed,
    /// Windows CNG could not generate a private temporary name.
    RandomSourceFailed,
    /// Every cryptographically random temporary name collided.
    TemporaryNameCollision,
    /// The same-directory temporary file could not be created exclusively.
    CreateTemporaryFile(io::Error),
    /// The complete encrypted container could not be written.
    WriteTemporaryFile(io::Error),
    /// File data and metadata could not be flushed before replacement.
    SyncTemporaryFile(io::Error),
    /// The temporary file could not be read back.
    ReadBackTemporaryFile(io::Error),
    /// Read-back bytes differ from the proposed encrypted container.
    ReadBackMismatch,
    /// The caller's authentication function rejected the bytes read back from disk.
    ReadBackAuthenticationFailed,
    /// A Windows path contained an embedded NUL and cannot be passed to a wide-character API.
    InvalidWindowsPath,
    /// Windows rejected the final atomic replacement; contains the Win32 error code.
    ReplaceFailed(u32),
    /// A test-only stage hook deliberately interrupted the transaction before replacement.
    FaultInjected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AtomicWriteStage {
    TemporaryCreated,
    BytesWritten,
    FileSynced,
    ReadBackAuthenticated,
    BeforeReplace,
}

/// Non-secret result of a completed encrypted-container replacement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AtomicWriteReport {
    /// Whether a regular target file existed before the replacement.
    pub replaced_existing: bool,
    /// Exact encrypted byte count persisted.
    pub bytes_written: u64,
}

/// Held cooperative lock that serializes CipherNest save transactions for one target.
///
/// The zero-length sidecar remains after the handle closes; only the exclusive open handle carries
/// lock ownership. Keeping the file avoids a delete/recreate race between cooperating processes.
pub struct VaultSaveLock {
    _file: File,
}

impl core::fmt::Debug for VaultSaveLock {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("VaultSaveLock([HELD])")
    }
}

/// Acquires a nonblocking, per-target cooperative save lock.
///
/// All CipherNest processes must hold this guard from the initial revision read through the
/// recovery write and final replacement. Failure is fail-closed; this function never waits while
/// holding UI or secret state.
pub fn acquire_vault_save_lock(target: &Path) -> Result<VaultSaveLock, AtomicFileError> {
    let canonical_target = resolve_canonical_target(target)?;
    let file_name = canonical_target
        .file_name()
        .ok_or(AtomicFileError::TargetHasNoFileName)?;
    let mut lock_name = file_name.to_os_string();
    lock_name.push(".ciphernest-save-lock");
    let lock_path = canonical_target
        .parent()
        .ok_or(AtomicFileError::TargetHasNoFileName)?
        .join(lock_name);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(lock_path)
        .map_err(AtomicFileError::AcquireSaveLock)?;
    if file
        .metadata()
        .map_err(AtomicFileError::AcquireSaveLock)?
        .file_attributes()
        & FILE_ATTRIBUTE_REPARSE_POINT
        != 0
    {
        return Err(AtomicFileError::SaveLockIsReparsePoint);
    }
    Ok(VaultSaveLock { _file: file })
}

/// Writes authenticated encrypted bytes to a private same-directory temporary file and atomically
/// replaces the target after flush, exact read-back comparison, and a second authentication pass.
///
/// `authenticate` is called before any temporary file is created and again on the bytes read back
/// from disk. In production the caller must strictly parse and cryptographically authenticate the
/// complete vault container. This platform crate intentionally has no access to plaintext or keys.
pub fn replace_encrypted_container_atomically<F>(
    target: &Path,
    encrypted_container: &[u8],
    authenticate: F,
) -> Result<AtomicWriteReport, AtomicFileError>
where
    F: FnMut(&[u8]) -> bool,
{
    replace_encrypted_container_atomically_with_hook(
        target,
        encrypted_container,
        authenticate,
        |_| Ok(()),
    )
}

/// Reads an existing regular, non-reparse-point target for higher-level authentication and
/// expected-revision checks.
///
/// Returned bytes are untrusted. The caller must strictly parse and cryptographically authenticate
/// them before making any decision or writing a recovery copy.
pub fn read_existing_container_for_update(target: &Path) -> Result<Vec<u8>, AtomicFileError> {
    let canonical_target = resolve_canonical_target(target)?;
    if !inspect_existing_target(&canonical_target)? {
        return Err(AtomicFileError::TargetNotFound);
    }
    std::fs::read(canonical_target).map_err(AtomicFileError::ReadTarget)
}

fn replace_encrypted_container_atomically_with_hook<F, H>(
    target: &Path,
    encrypted_container: &[u8],
    mut authenticate: F,
    mut stage_hook: H,
) -> Result<AtomicWriteReport, AtomicFileError>
where
    F: FnMut(&[u8]) -> bool,
    H: FnMut(AtomicWriteStage) -> Result<(), AtomicFileError>,
{
    let canonical_target = resolve_canonical_target(target)?;
    let canonical_parent = canonical_target
        .parent()
        .ok_or(AtomicFileError::TargetHasNoFileName)?;
    let replaced_existing = inspect_existing_target(&canonical_target)?;

    if !authenticate(encrypted_container) {
        return Err(AtomicFileError::InputAuthenticationFailed);
    }

    let mut temporary = create_private_temporary_file(canonical_parent)?;
    stage_hook(AtomicWriteStage::TemporaryCreated)?;
    temporary.write_all(encrypted_container)?;
    stage_hook(AtomicWriteStage::BytesWritten)?;
    temporary.sync_all()?;
    stage_hook(AtomicWriteStage::FileSynced)?;
    temporary.close();

    let read_back =
        std::fs::read(temporary.path()).map_err(AtomicFileError::ReadBackTemporaryFile)?;
    if read_back != encrypted_container {
        return Err(AtomicFileError::ReadBackMismatch);
    }
    if !authenticate(&read_back) {
        return Err(AtomicFileError::ReadBackAuthenticationFailed);
    }
    stage_hook(AtomicWriteStage::ReadBackAuthenticated)?;

    stage_hook(AtomicWriteStage::BeforeReplace)?;
    move_file_replacing(temporary.path(), &canonical_target)?;
    temporary.disarm();
    let bytes_written =
        u64::try_from(encrypted_container.len()).map_err(|_| AtomicFileError::ReadBackMismatch)?;
    Ok(AtomicWriteReport {
        replaced_existing,
        bytes_written,
    })
}

fn resolve_canonical_target(target: &Path) -> Result<PathBuf, AtomicFileError> {
    if !target.is_absolute() {
        return Err(AtomicFileError::TargetMustBeAbsolute);
    }
    let file_name = target
        .file_name()
        .ok_or(AtomicFileError::TargetHasNoFileName)?;
    let parent = target
        .parent()
        .ok_or(AtomicFileError::TargetHasNoFileName)?;
    let canonical_parent = parent
        .canonicalize()
        .map_err(AtomicFileError::ResolveParent)?;
    if !canonical_parent.is_dir() {
        return Err(AtomicFileError::ParentIsNotDirectory);
    }
    Ok(canonical_parent.join(file_name))
}

fn inspect_existing_target(target: &Path) -> Result<bool, AtomicFileError> {
    match std::fs::symlink_metadata(target) {
        Ok(metadata) => {
            if metadata.is_dir() {
                return Err(AtomicFileError::TargetIsDirectory);
            }
            if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(AtomicFileError::TargetIsReparsePoint);
            }
            Ok(true)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(AtomicFileError::InspectTarget(error)),
    }
}

fn create_private_temporary_file(parent: &Path) -> Result<TemporaryFile, AtomicFileError> {
    let mut random = WindowsCngRandomSource;
    for _ in 0..TEMPORARY_FILE_ATTEMPTS {
        let mut random_bytes = [0_u8; TEMPORARY_RANDOM_LENGTH];
        random
            .fill_bytes(&mut random_bytes)
            .map_err(|_| AtomicFileError::RandomSourceFailed)?;
        let path = parent.join(temporary_name(&random_bytes));
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => return Ok(TemporaryFile::new(file, path)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(AtomicFileError::CreateTemporaryFile(error)),
        }
    }
    Err(AtomicFileError::TemporaryNameCollision)
}

fn temporary_name(random_bytes: &[u8; TEMPORARY_RANDOM_LENGTH]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut name = String::with_capacity(20 + (TEMPORARY_RANDOM_LENGTH * 2));
    name.push_str(".ciphernest-");
    for byte in random_bytes {
        name.push(char::from(HEX[usize::from(*byte >> 4)]));
        name.push(char::from(HEX[usize::from(*byte & 0x0f)]));
    }
    name.push_str(".tmp");
    name
}

fn move_file_replacing(source: &Path, target: &Path) -> Result<(), AtomicFileError> {
    let source = nul_terminated_wide_path(source)?;
    let target = nul_terminated_wide_path(target)?;
    // SAFETY: both vectors are NUL-terminated UTF-16 paths retained for the duration of the call.
    // The temporary source is created in the canonical target parent, so COPY_ALLOWED is neither
    // required nor permitted. REPLACE_EXISTING is safe when the target does not yet exist.
    let result = unsafe {
        MoveFileExW(
            source.as_ptr(),
            target.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if result == 0 {
        // SAFETY: GetLastError has no pointer preconditions and is called immediately after failure.
        return Err(AtomicFileError::ReplaceFailed(unsafe { GetLastError() }));
    }
    Ok(())
}

fn nul_terminated_wide_path(path: &Path) -> Result<Vec<u16>, AtomicFileError> {
    let mut wide = Vec::new();
    for unit in path.as_os_str().encode_wide() {
        if unit == 0 {
            return Err(AtomicFileError::InvalidWindowsPath);
        }
        wide.push(unit);
    }
    wide.push(0);
    Ok(wide)
}

struct TemporaryFile {
    file: Option<File>,
    path: PathBuf,
    armed: bool,
}

impl TemporaryFile {
    fn new(file: File, path: PathBuf) -> Self {
        Self {
            file: Some(file),
            path,
            armed: true,
        }
    }

    fn write_all(&mut self, bytes: &[u8]) -> Result<(), AtomicFileError> {
        let file = self.file.as_mut().ok_or_else(|| {
            AtomicFileError::WriteTemporaryFile(io::Error::other(
                "temporary file was already closed",
            ))
        })?;
        file.write_all(bytes)
            .map_err(AtomicFileError::WriteTemporaryFile)
    }

    fn sync_all(&mut self) -> Result<(), AtomicFileError> {
        let file = self.file.as_mut().ok_or_else(|| {
            AtomicFileError::SyncTemporaryFile(io::Error::other(
                "temporary file was already closed",
            ))
        })?;
        file.sync_all().map_err(AtomicFileError::SyncTemporaryFile)
    }

    fn close(&mut self) {
        drop(self.file.take());
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TemporaryFile {
    fn drop(&mut self) {
        self.close();
        if self.armed {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use mmp_domain::CryptographicRandomSource;

    use super::{
        AtomicFileError, AtomicWriteStage, WindowsCngRandomSource, acquire_vault_save_lock,
        replace_encrypted_container_atomically, replace_encrypted_container_atomically_with_hook,
        temporary_name,
    };

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn create() -> Self {
            let root = std::env::temp_dir();
            let mut random = WindowsCngRandomSource;
            for _ in 0..8 {
                let mut bytes = [0_u8; 16];
                if let Err(error) = random.fill_bytes(&mut bytes) {
                    panic!("Windows CNG failed during fixture setup: {error:?}");
                }
                let path = root.join(format!("mmp-atomic-test-{}", temporary_name(&bytes)));
                match std::fs::create_dir(&path) {
                    Ok(()) => return Self(path),
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(error) => panic!("test directory creation failed: {error:?}"),
                }
            }
            panic!("could not allocate a unique test directory")
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let Ok(resolved_root) = std::env::temp_dir().canonicalize() else {
                return;
            };
            let Ok(resolved_target) = self.0.canonicalize() else {
                return;
            };
            if resolved_target.parent() == Some(resolved_root.as_path())
                && resolved_target
                    .file_name()
                    .is_some_and(|name| name.to_string_lossy().starts_with("mmp-atomic-test-"))
            {
                let _ = std::fs::remove_dir_all(&resolved_target);
            }
        }
    }

    fn no_temporary_files(directory: &Path) -> bool {
        let entries = match directory.read_dir() {
            Ok(entries) => entries,
            Err(_) => return false,
        };
        entries.filter_map(Result::ok).all(|entry| {
            !entry
                .file_name()
                .to_string_lossy()
                .starts_with(".ciphernest-")
        })
    }

    fn read_fixture(path: &Path) -> Vec<u8> {
        std::fs::read(path).unwrap_or_else(|error| panic!("fixture read failed: {error:?}"))
    }

    #[test]
    fn creates_and_replaces_only_after_two_authentication_passes() {
        let directory = TestDirectory::create();
        let target = directory.path().join("synthetic.mmpvault");
        let first = b"authenticated synthetic encrypted container one";
        let second = b"authenticated synthetic encrypted container two";
        let mut authentication_calls = 0;

        let created = replace_encrypted_container_atomically(&target, first, |candidate| {
            authentication_calls += 1;
            candidate == first
        })
        .unwrap_or_else(|error| panic!("initial atomic save failed: {error:?}"));
        assert!(!created.replaced_existing);
        assert_eq!(created.bytes_written, first.len() as u64);
        assert_eq!(authentication_calls, 2);
        assert_eq!(read_fixture(&target), first);

        let replaced = replace_encrypted_container_atomically(&target, second, |candidate| {
            candidate == second
        })
        .unwrap_or_else(|error| panic!("replacement atomic save failed: {error:?}"));
        assert!(replaced.replaced_existing);
        assert_eq!(read_fixture(&target), second);
        assert!(no_temporary_files(directory.path()));
    }

    #[test]
    fn rejected_input_never_changes_the_current_file_or_leaves_a_temporary() {
        let directory = TestDirectory::create();
        let target = directory.path().join("synthetic.mmpvault");
        let current = b"current authenticated encrypted bytes";
        if let Err(error) = std::fs::write(&target, current) {
            panic!("fixture write failed: {error:?}");
        }

        let result = replace_encrypted_container_atomically(
            &target,
            b"rejected candidate encrypted bytes",
            |_| false,
        );

        assert!(matches!(
            result,
            Err(AtomicFileError::InputAuthenticationFailed)
        ));
        assert_eq!(read_fixture(&target), current);
        assert!(no_temporary_files(directory.path()));
    }

    #[test]
    fn relative_targets_are_rejected_before_authentication_or_io() {
        let mut called = false;
        let result = replace_encrypted_container_atomically(
            Path::new("relative-vault.mmpvault"),
            b"synthetic",
            |_| {
                called = true;
                true
            },
        );

        assert!(matches!(result, Err(AtomicFileError::TargetMustBeAbsolute)));
        assert!(!called);
    }

    #[test]
    fn every_injected_pre_replace_interruption_preserves_current_and_cleans_temporary() {
        let stages = [
            AtomicWriteStage::TemporaryCreated,
            AtomicWriteStage::BytesWritten,
            AtomicWriteStage::FileSynced,
            AtomicWriteStage::ReadBackAuthenticated,
            AtomicWriteStage::BeforeReplace,
        ];
        for failure_stage in stages {
            let directory = TestDirectory::create();
            let target = directory.path().join("synthetic.mmpvault");
            let current = b"current authenticated encrypted bytes";
            if let Err(error) = std::fs::write(&target, current) {
                panic!("fixture write failed: {error:?}");
            }
            let candidate = b"new authenticated encrypted bytes";

            let result = replace_encrypted_container_atomically_with_hook(
                &target,
                candidate,
                |bytes| bytes == candidate,
                |stage| {
                    if stage == failure_stage {
                        Err(AtomicFileError::FaultInjected)
                    } else {
                        Ok(())
                    }
                },
            );

            assert!(matches!(result, Err(AtomicFileError::FaultInjected)));
            assert_eq!(read_fixture(&target), current);
            assert!(no_temporary_files(directory.path()));
        }
    }

    #[test]
    fn cooperative_save_lock_is_exclusive_and_reusable_after_drop() {
        let directory = TestDirectory::create();
        let target = directory.path().join("synthetic.mmpvault");
        let first = acquire_vault_save_lock(&target)
            .unwrap_or_else(|error| panic!("first save lock failed: {error:?}"));
        assert!(matches!(
            acquire_vault_save_lock(&target),
            Err(AtomicFileError::AcquireSaveLock(_))
        ));
        drop(first);
        let second = acquire_vault_save_lock(&target)
            .unwrap_or_else(|error| panic!("reacquiring save lock failed: {error:?}"));
        assert_eq!(format!("{second:?}"), "VaultSaveLock([HELD])");
    }
}
