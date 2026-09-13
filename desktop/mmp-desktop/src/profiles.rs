use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};

use mmp_crypto::SecretBytes;
use mmp_domain::CryptographicRandomSource;
use mmp_platform_windows::WindowsCngRandomSource;

use crate::{DesktopVaultCreationError, create_new_vault_v1_at_path, recovery_path_for_vault};

/// Stable selector ID for the existing root-level compatibility vault.
pub const DEFAULT_LOCAL_PROFILE_ID: &str = "default";

const PROFILE_DIRECTORY_NAME: &str = "profiles";
const PROFILE_NAME_FILE: &str = "profile-name.txt";
const VAULT_FILE_NAME: &str = "vault.mmpv";
const PROFILE_ID_LENGTH: usize = 32;
const MAX_PROFILE_NAME_CHARACTERS: usize = 64;
const MAX_PROFILE_NAME_BYTES: u64 = 256;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

/// One lock-screen-visible local profile and its isolated vault path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalVaultProfile {
    id: String,
    display_name: String,
    vault_path: PathBuf,
}

impl LocalVaultProfile {
    /// Stable non-secret selector ID.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Lock-screen-visible local display name.
    #[must_use]
    pub fn display_name(&self) -> &str {
        &self.display_name
    }

    /// Exact isolated vault path selected by this profile.
    #[must_use]
    pub fn vault_path(&self) -> &Path {
        &self.vault_path
    }
}

/// Failure while reading the lock-screen-visible local profile list.
#[derive(Debug)]
pub enum LocalProfileDiscoveryError {
    /// The default vault path is not an absolute child of an application directory.
    InvalidDefaultVaultPath,
    /// The application or profiles directory could not be inspected.
    Inspect(std::io::Error),
    /// A profiles path exists but is not a normal directory.
    UnsafeProfilesDirectory,
    /// A profile directory or metadata file is a link or another reparse point.
    UnsafeProfileEntry,
}

/// Failure while creating a new isolated local profile.
#[derive(Debug)]
pub enum LocalProfileCreationError {
    /// The visible profile name is empty, contains line controls, or exceeds its fixed limit.
    InvalidDisplayName,
    /// The supplied default vault path has no safe absolute application directory.
    InvalidDefaultVaultPath,
    /// The profiles directory could not be safely prepared.
    PrepareProfilesDirectory(std::io::Error),
    /// A profiles path exists but is not a normal directory.
    UnsafeProfilesDirectory,
    /// Windows CNG did not provide a usable random profile identifier.
    RandomSourceUnavailable,
    /// Fresh random identifiers repeatedly collided with existing paths.
    IdentifierCollisions,
    /// The profile staging directory or its metadata could not be written.
    WriteMetadata(std::io::Error),
    /// The isolated encrypted vault could not be created.
    CreateVault(DesktopVaultCreationError),
    /// The completed staging directory could not be atomically published.
    Publish(std::io::Error),
}

/// Discovers valid local profiles without moving or rewriting any vault.
pub fn discover_local_profiles(
    default_vault_path: &Path,
) -> Result<Vec<LocalVaultProfile>, LocalProfileDiscoveryError> {
    let application_directory = application_directory(default_vault_path)
        .ok_or(LocalProfileDiscoveryError::InvalidDefaultVaultPath)?;
    let profiles_directory = application_directory.join(PROFILE_DIRECTORY_NAME);
    let mut profiles = Vec::new();
    let default_recovery_exists = recovery_path_for_vault(default_vault_path)
        .map(|path| path.is_file())
        .unwrap_or(false);
    if default_vault_path.is_file() || default_recovery_exists {
        profiles.push(LocalVaultProfile {
            id: DEFAULT_LOCAL_PROFILE_ID.to_owned(),
            display_name: "默认保险库".to_owned(),
            vault_path: default_vault_path.to_path_buf(),
        });
    }

    match fs::symlink_metadata(&profiles_directory) {
        Ok(metadata) => validate_directory(&metadata)
            .map_err(|()| LocalProfileDiscoveryError::UnsafeProfilesDirectory)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if profiles.is_empty() {
                profiles.push(default_profile(default_vault_path));
            }
            return Ok(profiles);
        }
        Err(error) => return Err(LocalProfileDiscoveryError::Inspect(error)),
    }

    let entries = fs::read_dir(&profiles_directory).map_err(LocalProfileDiscoveryError::Inspect)?;
    for entry in entries {
        let entry = entry.map_err(LocalProfileDiscoveryError::Inspect)?;
        let id = entry.file_name().to_string_lossy().into_owned();
        if !valid_profile_id(&id) {
            continue;
        }
        let profile_directory = entry.path();
        let metadata = fs::symlink_metadata(&profile_directory)
            .map_err(LocalProfileDiscoveryError::Inspect)?;
        validate_directory(&metadata)
            .map_err(|()| LocalProfileDiscoveryError::UnsafeProfileEntry)?;
        let name_path = profile_directory.join(PROFILE_NAME_FILE);
        let vault_path = profile_directory.join(VAULT_FILE_NAME);
        if !safe_regular_file(&name_path, MAX_PROFILE_NAME_BYTES)? {
            continue;
        }
        let recovery_exists = match recovery_path_for_vault(&vault_path) {
            Ok(path) => safe_regular_file(&path, 64 * 1024 * 1024)?,
            Err(_) => false,
        };
        let vault_or_recovery =
            safe_regular_file(&vault_path, 64 * 1024 * 1024)? || recovery_exists;
        if !vault_or_recovery {
            continue;
        }
        let name = fs::read_to_string(&name_path).map_err(LocalProfileDiscoveryError::Inspect)?;
        let name = name.trim_end_matches(['\r', '\n']);
        if !valid_display_name(name) {
            continue;
        }
        profiles.push(LocalVaultProfile {
            id,
            display_name: name.to_owned(),
            vault_path,
        });
    }
    if profiles.is_empty() {
        profiles.push(default_profile(default_vault_path));
    }
    let sortable_start = usize::from(
        profiles
            .first()
            .is_some_and(|profile| profile.id == DEFAULT_LOCAL_PROFILE_ID),
    );
    profiles[sortable_start..]
        .sort_unstable_by(|left, right| left.display_name.cmp(&right.display_name));
    Ok(profiles)
}

/// Creates a new encrypted profile in a staging directory and publishes it with one rename.
pub fn create_local_profile(
    default_vault_path: &Path,
    display_name: &str,
    master_password: &SecretBytes,
) -> Result<LocalVaultProfile, LocalProfileCreationError> {
    if !valid_display_name(display_name) {
        return Err(LocalProfileCreationError::InvalidDisplayName);
    }
    let application_directory = application_directory(default_vault_path)
        .ok_or(LocalProfileCreationError::InvalidDefaultVaultPath)?;
    let profiles_directory = application_directory.join(PROFILE_DIRECTORY_NAME);
    match fs::create_dir(&profiles_directory) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(LocalProfileCreationError::PrepareProfilesDirectory(error)),
    }
    let metadata = fs::symlink_metadata(&profiles_directory)
        .map_err(LocalProfileCreationError::PrepareProfilesDirectory)?;
    validate_directory(&metadata)
        .map_err(|()| LocalProfileCreationError::UnsafeProfilesDirectory)?;

    for _ in 0..16 {
        let id = random_profile_id()?;
        let staging = profiles_directory.join(format!(".creating-{id}"));
        let published = profiles_directory.join(&id);
        match fs::create_dir(&staging) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(LocalProfileCreationError::WriteMetadata(error)),
        }
        let result = (|| {
            let name_path = staging.join(PROFILE_NAME_FILE);
            let mut name_file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&name_path)
                .map_err(LocalProfileCreationError::WriteMetadata)?;
            name_file
                .write_all(display_name.as_bytes())
                .and_then(|()| name_file.sync_all())
                .map_err(LocalProfileCreationError::WriteMetadata)?;
            drop(name_file);
            let staged_vault = staging.join(VAULT_FILE_NAME);
            create_new_vault_v1_at_path(&staged_vault, master_password)
                .map_err(LocalProfileCreationError::CreateVault)?;
            fs::rename(&staging, &published).map_err(LocalProfileCreationError::Publish)?;
            Ok(LocalVaultProfile {
                id,
                display_name: display_name.to_owned(),
                vault_path: published.join(VAULT_FILE_NAME),
            })
        })();
        if result.is_err() {
            remove_failed_staging_directory(&profiles_directory, &staging);
        }
        return result;
    }
    Err(LocalProfileCreationError::IdentifierCollisions)
}

fn application_directory(default_vault_path: &Path) -> Option<&Path> {
    default_vault_path
        .is_absolute()
        .then(|| default_vault_path.parent())
        .flatten()
}

fn default_profile(default_vault_path: &Path) -> LocalVaultProfile {
    LocalVaultProfile {
        id: DEFAULT_LOCAL_PROFILE_ID.to_owned(),
        display_name: "默认保险库".to_owned(),
        vault_path: default_vault_path.to_path_buf(),
    }
}

fn valid_profile_id(id: &str) -> bool {
    id.len() == PROFILE_ID_LENGTH
        && id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_display_name(name: &str) -> bool {
    !name.trim().is_empty()
        && name.len() <= MAX_PROFILE_NAME_BYTES as usize
        && name.chars().count() <= MAX_PROFILE_NAME_CHARACTERS
        && !name.chars().any(|character| {
            character == '\r' || character == '\n' || character == '\t' || character == '\0'
        })
}

fn validate_directory(metadata: &fs::Metadata) -> Result<(), ()> {
    if metadata.is_dir() && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
        Ok(())
    } else {
        Err(())
    }
}

fn safe_regular_file(path: &Path, maximum_length: u64) -> Result<bool, LocalProfileDiscoveryError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(LocalProfileDiscoveryError::UnsafeProfileEntry);
            }
            if metadata.is_file() && metadata.len() <= maximum_length {
                Ok(true)
            } else {
                Ok(false)
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(LocalProfileDiscoveryError::Inspect(error)),
    }
}

fn random_profile_id() -> Result<String, LocalProfileCreationError> {
    let mut bytes = [0_u8; 16];
    WindowsCngRandomSource
        .fill_bytes(&mut bytes)
        .map_err(|_| LocalProfileCreationError::RandomSourceUnavailable)?;
    if bytes.iter().all(|byte| *byte == 0) {
        return Err(LocalProfileCreationError::RandomSourceUnavailable);
    }
    let mut id = String::with_capacity(PROFILE_ID_LENGTH);
    for byte in bytes {
        write!(&mut id, "{byte:02x}")
            .map_err(|_| LocalProfileCreationError::RandomSourceUnavailable)?;
    }
    Ok(id)
}

fn remove_failed_staging_directory(parent: &Path, staging: &Path) {
    if staging.parent() == Some(parent)
        && staging.file_name().is_some_and(|name| {
            name.to_string_lossy().starts_with(".creating-")
                && name.to_string_lossy().len() == ".creating-".len() + PROFILE_ID_LENGTH
        })
    {
        let _ = fs::remove_dir_all(staging);
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use mmp_crypto::SecretBytes;
    use mmp_vault::open_structured_vault_v1;

    use super::{
        DEFAULT_LOCAL_PROFILE_ID, create_local_profile, discover_local_profiles, valid_display_name,
    };

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn create() -> Self {
            let root = std::env::temp_dir();
            for serial in 0..128_u16 {
                let path = root.join(format!(
                    "mmp-desktop-profile-test-{}-{serial}",
                    std::process::id()
                ));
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
                && resolved_target.file_name().is_some_and(|name| {
                    name.to_string_lossy()
                        .starts_with("mmp-desktop-profile-test-")
                })
            {
                let _ = std::fs::remove_dir_all(&resolved_target);
            }
        }
    }

    #[test]
    fn empty_install_synthesizes_default_and_ignores_unpublished_staging() {
        let directory = TestDirectory::create();
        let default_vault = directory.path().join("vault.mmpv");
        let profiles = discover_local_profiles(&default_vault)
            .unwrap_or_else(|error| panic!("profile discovery failed: {error:?}"));
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].id(), DEFAULT_LOCAL_PROFILE_ID);
        assert_eq!(profiles[0].vault_path(), default_vault);

        let staging = directory
            .path()
            .join("profiles")
            .join(format!(".creating-{}", "1".repeat(32)));
        std::fs::create_dir_all(staging)
            .unwrap_or_else(|error| panic!("staging creation failed: {error:?}"));
        let profiles = discover_local_profiles(&default_vault)
            .unwrap_or_else(|error| panic!("profile rediscovery failed: {error:?}"));
        assert_eq!(profiles.len(), 1);
        assert!(valid_display_name("家庭保险库"));
        assert!(!valid_display_name("bad\nname"));
    }

    #[test]
    fn new_profile_is_isolated_and_does_not_rewrite_the_default_vault() {
        let directory = TestDirectory::create();
        let default_vault = directory.path().join("vault.mmpv");
        let original = b"existing default vault sentinel";
        std::fs::write(&default_vault, original)
            .unwrap_or_else(|error| panic!("default sentinel write failed: {error:?}"));
        let password = SecretBytes::from_utf8("correct horse battery staple".to_owned());

        let created = create_local_profile(&default_vault, "工作", &password)
            .unwrap_or_else(|error| panic!("profile creation failed: {error:?}"));

        assert_ne!(created.id(), DEFAULT_LOCAL_PROFILE_ID);
        assert_ne!(created.vault_path(), default_vault);
        assert_eq!(
            std::fs::read(&default_vault)
                .unwrap_or_else(|error| panic!("default sentinel read failed: {error:?}")),
            original
        );
        let encrypted = std::fs::read(created.vault_path())
            .unwrap_or_else(|error| panic!("new vault read failed: {error:?}"));
        open_structured_vault_v1(&encrypted, &password)
            .unwrap_or_else(|error| panic!("new vault authentication failed: {error:?}"));
        let discovered = discover_local_profiles(&default_vault)
            .unwrap_or_else(|error| panic!("profile discovery failed: {error:?}"));
        assert_eq!(discovered.len(), 2);
        assert!(
            discovered
                .iter()
                .any(|profile| profile.id() == created.id())
        );
    }
}
