use crate::AuditChangedFieldsV1;

/// Smallest accepted automatic-lock timeout in seconds.
pub const MIN_AUTO_LOCK_SECONDS: u32 = 30;
/// Largest accepted automatic-lock timeout in seconds.
pub const MAX_AUTO_LOCK_SECONDS: u32 = 24 * 60 * 60;
/// Smallest accepted clipboard-clear timeout in seconds.
pub const MIN_CLIPBOARD_CLEAR_SECONDS: u16 = 5;
/// Largest accepted clipboard-clear timeout in seconds.
pub const MAX_CLIPBOARD_CLEAR_SECONDS: u16 = 10 * 60;
/// Largest retained history count supported by payload v1.
pub const MAX_HISTORY_VERSIONS: u16 = 256;
/// Largest age limit accepted by payload v1, roughly one hundred years.
pub const MAX_HISTORY_AGE_DAYS: u16 = 36_500;

/// Closed theme selection stored inside the encrypted vault payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ThemeModeV1 {
    /// Follow the operating-system preference.
    System = 0,
    /// Force the light palette.
    Light = 1,
    /// Force the dark palette.
    Dark = 2,
}

impl ThemeModeV1 {
    pub(crate) const fn from_byte(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::System),
            1 => Some(Self::Light),
            2 => Some(Self::Dark),
            _ => None,
        }
    }
}

/// Password-history retention policy stored once per vault.
///
/// `max_age_days == 0` means no age limit; the count limit always applies when history is enabled.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PasswordHistoryPolicyV1 {
    /// Do not create new history snapshots. Existing snapshots require an explicit prune action.
    Disabled,
    /// Retain at most `max_versions`, optionally bounded by age.
    Enabled {
        /// Maximum snapshots retained per entry.
        max_versions: u16,
        /// Maximum snapshot age in whole days, or zero for no age limit.
        max_age_days: u16,
    },
}

impl PasswordHistoryPolicyV1 {
    /// Creates an enabled, resource-bounded history policy.
    pub const fn enabled(
        max_versions: u16,
        max_age_days: u16,
    ) -> Result<Self, SettingsFormatError> {
        if max_versions == 0 || max_versions > MAX_HISTORY_VERSIONS {
            return Err(SettingsFormatError::InvalidHistoryVersionLimit);
        }
        if max_age_days > MAX_HISTORY_AGE_DAYS {
            return Err(SettingsFormatError::InvalidHistoryAgeLimit);
        }
        Ok(Self::Enabled {
            max_versions,
            max_age_days,
        })
    }

    /// Maximum retained versions when enabled.
    #[must_use]
    pub const fn max_versions(self) -> Option<u16> {
        match self {
            Self::Disabled => None,
            Self::Enabled { max_versions, .. } => Some(max_versions),
        }
    }

    /// Maximum retained age in days, with zero meaning no age limit.
    #[must_use]
    pub const fn max_age_days(self) -> Option<u16> {
        match self {
            Self::Disabled => None,
            Self::Enabled { max_age_days, .. } => Some(max_age_days),
        }
    }
}

/// Strict validation failure for encrypted non-secret vault settings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SettingsFormatError {
    /// The theme discriminator is unknown.
    UnsupportedTheme,
    /// The automatic-lock timeout is outside the accepted safety envelope.
    InvalidAutoLockTimeout,
    /// The clipboard-clear timeout is outside the accepted safety envelope.
    InvalidClipboardClearTimeout,
    /// The floating-ball boolean is not canonically encoded.
    InvalidFloatingBallFlag,
    /// The motion-effects boolean is not canonically encoded.
    InvalidMotionEffectsFlag,
    /// The history-policy discriminator or disabled-policy fields are noncanonical.
    InvalidHistoryPolicy,
    /// The enabled history count is zero or exceeds the format ceiling.
    InvalidHistoryVersionLimit,
    /// The history age limit exceeds the format ceiling.
    InvalidHistoryAgeLimit,
}

/// Non-secret user settings authenticated inside the outer vault payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VaultSettingsV1 {
    theme: ThemeModeV1,
    accent_rgb: [u8; 3],
    auto_lock_seconds: u32,
    clipboard_clear_seconds: u16,
    floating_ball_enabled: bool,
    motion_effects_enabled: bool,
    history_policy: PasswordHistoryPolicyV1,
}

impl VaultSettingsV1 {
    /// Creates validated settings. Every field has a fixed, canonical representation.
    pub const fn new(
        theme: ThemeModeV1,
        accent_rgb: [u8; 3],
        auto_lock_seconds: u32,
        clipboard_clear_seconds: u16,
        floating_ball_enabled: bool,
        motion_effects_enabled: bool,
        history_policy: PasswordHistoryPolicyV1,
    ) -> Result<Self, SettingsFormatError> {
        if auto_lock_seconds < MIN_AUTO_LOCK_SECONDS || auto_lock_seconds > MAX_AUTO_LOCK_SECONDS {
            return Err(SettingsFormatError::InvalidAutoLockTimeout);
        }
        if clipboard_clear_seconds < MIN_CLIPBOARD_CLEAR_SECONDS
            || clipboard_clear_seconds > MAX_CLIPBOARD_CLEAR_SECONDS
        {
            return Err(SettingsFormatError::InvalidClipboardClearTimeout);
        }
        match history_policy {
            PasswordHistoryPolicyV1::Disabled => {}
            PasswordHistoryPolicyV1::Enabled {
                max_versions,
                max_age_days,
            } => {
                if max_versions == 0 || max_versions > MAX_HISTORY_VERSIONS {
                    return Err(SettingsFormatError::InvalidHistoryVersionLimit);
                }
                if max_age_days > MAX_HISTORY_AGE_DAYS {
                    return Err(SettingsFormatError::InvalidHistoryAgeLimit);
                }
            }
        }
        Ok(Self {
            theme,
            accent_rgb,
            auto_lock_seconds,
            clipboard_clear_seconds,
            floating_ball_enabled,
            motion_effects_enabled,
            history_policy,
        })
    }

    /// Selected palette mode.
    #[must_use]
    pub const fn theme(self) -> ThemeModeV1 {
        self.theme
    }

    /// User-selected RGB accent color.
    #[must_use]
    pub const fn accent_rgb(self) -> [u8; 3] {
        self.accent_rgb
    }

    /// Automatic-lock timeout in seconds.
    #[must_use]
    pub const fn auto_lock_seconds(self) -> u32 {
        self.auto_lock_seconds
    }

    /// Conditional clipboard-clear timeout in seconds.
    #[must_use]
    pub const fn clipboard_clear_seconds(self) -> u16 {
        self.clipboard_clear_seconds
    }

    /// Whether the small floating-ball surface is enabled.
    #[must_use]
    pub const fn floating_ball_enabled(self) -> bool {
        self.floating_ball_enabled
    }

    /// Whether decorative motion and transition effects are enabled.
    #[must_use]
    pub const fn motion_effects_enabled(self) -> bool {
        self.motion_effects_enabled
    }

    /// Password-history creation and retention policy.
    #[must_use]
    pub const fn history_policy(self) -> PasswordHistoryPolicyV1 {
        self.history_policy
    }

    /// Returns only the whitelisted setting field names that differ from `previous`.
    #[must_use]
    pub fn changed_fields_from(self, previous: Self) -> AuditChangedFieldsV1 {
        let mut changed = AuditChangedFieldsV1::NONE;
        if self.theme as u8 != previous.theme as u8
            || self.accent_rgb != previous.accent_rgb
            || self.motion_effects_enabled != previous.motion_effects_enabled
        {
            changed = changed.union(AuditChangedFieldsV1::THEME);
        }
        if self.auto_lock_seconds != previous.auto_lock_seconds {
            changed = changed.union(AuditChangedFieldsV1::AUTO_LOCK);
        }
        if self.clipboard_clear_seconds != previous.clipboard_clear_seconds {
            changed = changed.union(AuditChangedFieldsV1::CLIPBOARD_TIMEOUT);
        }
        if self.floating_ball_enabled != previous.floating_ball_enabled {
            changed = changed.union(AuditChangedFieldsV1::FLOATING_BALL);
        }
        if self.history_policy != previous.history_policy {
            changed = changed.union(AuditChangedFieldsV1::HISTORY_POLICY);
        }
        changed
    }
}

impl Default for VaultSettingsV1 {
    fn default() -> Self {
        Self {
            theme: ThemeModeV1::System,
            accent_rgb: [0x46, 0x88, 0xbb],
            auto_lock_seconds: 5 * 60,
            clipboard_clear_seconds: 20,
            floating_ball_enabled: true,
            motion_effects_enabled: true,
            // Privacy-conservative default: history is opt-in.
            history_policy: PasswordHistoryPolicyV1::Disabled,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_AUTO_LOCK_SECONDS, MAX_HISTORY_AGE_DAYS, PasswordHistoryPolicyV1, SettingsFormatError,
        ThemeModeV1, VaultSettingsV1,
    };
    use crate::AuditChangedFieldsV1;

    #[test]
    fn defaults_are_bounded_and_history_is_opt_in() {
        let settings = VaultSettingsV1::default();
        assert_eq!(settings.theme(), ThemeModeV1::System);
        assert_eq!(settings.auto_lock_seconds(), 300);
        assert_eq!(settings.clipboard_clear_seconds(), 20);
        assert!(settings.floating_ball_enabled());
        assert!(settings.motion_effects_enabled());
        assert_eq!(settings.history_policy(), PasswordHistoryPolicyV1::Disabled);
    }

    #[test]
    fn rejects_unsafe_timeouts_and_unbounded_history() {
        assert_eq!(
            VaultSettingsV1::new(
                ThemeModeV1::Dark,
                [1, 2, 3],
                MAX_AUTO_LOCK_SECONDS + 1,
                20,
                true,
                true,
                PasswordHistoryPolicyV1::Disabled,
            ),
            Err(SettingsFormatError::InvalidAutoLockTimeout)
        );
        assert_eq!(
            PasswordHistoryPolicyV1::enabled(0, 0),
            Err(SettingsFormatError::InvalidHistoryVersionLimit)
        );
        assert_eq!(
            PasswordHistoryPolicyV1::enabled(1, MAX_HISTORY_AGE_DAYS + 1),
            Err(SettingsFormatError::InvalidHistoryAgeLimit)
        );
    }

    #[test]
    fn changed_fields_never_contain_setting_values() {
        let previous = VaultSettingsV1::default();
        let changed = VaultSettingsV1::new(
            ThemeModeV1::Dark,
            [1, 2, 3],
            600,
            30,
            false,
            false,
            PasswordHistoryPolicyV1::enabled(5, 90)
                .unwrap_or_else(|error| panic!("history policy rejected: {error:?}")),
        )
        .unwrap_or_else(|error| panic!("settings rejected: {error:?}"));
        assert_eq!(
            changed.changed_fields_from(previous),
            AuditChangedFieldsV1::THEME
                .union(AuditChangedFieldsV1::AUTO_LOCK)
                .union(AuditChangedFieldsV1::CLIPBOARD_TIMEOUT)
                .union(AuditChangedFieldsV1::FLOATING_BALL)
                .union(AuditChangedFieldsV1::HISTORY_POLICY)
        );

        let motion_only = VaultSettingsV1::new(
            previous.theme(),
            previous.accent_rgb(),
            previous.auto_lock_seconds(),
            previous.clipboard_clear_seconds(),
            previous.floating_ball_enabled(),
            false,
            previous.history_policy(),
        )
        .unwrap_or_else(|error| panic!("motion-only settings rejected: {error:?}"));
        assert_eq!(
            motion_only.changed_fields_from(previous),
            AuditChangedFieldsV1::THEME
        );
    }
}
