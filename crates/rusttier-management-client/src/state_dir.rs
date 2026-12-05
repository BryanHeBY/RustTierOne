//! Choose a state directory from application overrides and platform defaults.

use std::path::PathBuf;

#[cfg(windows)]
use crate::windows;

/// Resolve the default directory shared by the local client and daemon.
pub fn default_state_dir() -> PathBuf {
    if let Some(directory) = std::env::var_os("RUSTTIER_HOME").filter(|path| !path.is_empty()) {
        return directory.into();
    }
    #[cfg(windows)]
    return windows_service_state_dir();
    #[cfg(target_os = "macos")]
    return PathBuf::from("/Library/Application Support/RustTierOne");
    #[cfg(not(any(windows, target_os = "macos")))]
    PathBuf::from("/var/lib/rusttier-one")
}

/// Return the installed Windows service's conventional state directory without CLI overrides.
#[cfg(windows)]
pub fn windows_service_state_dir() -> PathBuf {
    common_app_data().join("RustTierOne")
}

#[cfg(windows)]
fn common_app_data() -> PathBuf {
    windows::common_app_data().unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
}

pub(super) fn zerotier_home() -> PathBuf {
    if let Some(directory) = std::env::var_os("ZEROTIER_HOME").filter(|path| !path.is_empty()) {
        return directory.into();
    }
    #[cfg(windows)]
    return common_app_data().join("ZeroTier").join("One");
    #[cfg(target_os = "macos")]
    return PathBuf::from("/Library/Application Support/ZeroTier/One");
    #[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
    return PathBuf::from("/var/db/zerotier-one");
    #[cfg(not(any(
        windows,
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd"
    )))]
    PathBuf::from("/var/lib/zerotier-one")
}
