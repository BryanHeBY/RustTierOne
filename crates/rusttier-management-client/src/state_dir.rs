//! Choose a state directory from application overrides and platform defaults.

use std::ffi::OsString;
use std::path::PathBuf;

#[cfg(windows)]
use crate::windows;

/// Resolve the default directory shared by the local client and daemon.
pub fn default_state_dir() -> PathBuf {
    if let Some(directory) = state_dir_override(|name| std::env::var_os(name)) {
        return directory;
    }
    #[cfg(windows)]
    return windows::common_app_data()
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
        .join("RustTierOne");
    #[cfg(not(windows))]
    PathBuf::from("/var/lib/rusttier-one")
}

fn state_dir_override(mut read_variable: impl FnMut(&str) -> Option<OsString>) -> Option<PathBuf> {
    ["RUSTTIER_HOME", "ZEROTIER_HOME"]
        .into_iter()
        .find_map(|name| read_variable(name).filter(|value| !value.is_empty()))
        .map(PathBuf::from)
}

#[cfg(test)]
#[test]
fn rusttier_home_overrides_the_zerotier_compatibility_variable() {
    let preferred = state_dir_override(|name| Some(name.into()));
    assert_eq!(preferred, Some(PathBuf::from("RUSTTIER_HOME")));
    let compatible =
        state_dir_override(|name| Some(if name == "RUSTTIER_HOME" { "" } else { name }.into()));
    assert_eq!(compatible, Some(PathBuf::from("ZEROTIER_HOME")));
    assert!(state_dir_override(|_| None).is_none());
}
