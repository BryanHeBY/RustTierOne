//! Share source discovery and offline migration replies with the CLI and tray.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Resolve the conventional ZeroTier state directory or its source override.
pub fn default_source_dir() -> PathBuf {
    super::state_dir::zerotier_home()
}

/// An offline import preview or the result of applying the same import.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Report {
    /// Selected ZeroTier state directory.
    pub source: PathBuf,
    /// Selected RustTier state directory.
    pub destination: PathBuf,
    /// Address encoded by the source identity.
    pub address: String,
    /// Existing RustTier node address, if the destination has an identity.
    pub previous_address: Option<String>,
    /// Whether the destination address was verified against its private identity.
    #[serde(default)]
    pub previous_address_verified: bool,
    /// Networks that will be requested with the source identity.
    pub networks: Vec<String>,
    /// Validated local Moon definitions that will be installed.
    pub moons: Vec<String>,
    /// Global settings copied from local.conf.
    pub settings: Vec<String>,
    /// Whether an instance using the source state is running.
    pub source_running: bool,
    /// Whether a registered target service can be switched on this platform.
    pub can_activate: bool,
    /// Backup directory retained after applying an import.
    pub backup: Option<PathBuf>,
    /// Whether the import has been applied.
    pub applied: bool,
    /// Whether the result was verified against a running RustTier service.
    pub activated: bool,
}

impl Report {
    /// Whether applying this preview requires explicit identity replacement consent.
    pub fn replaces_identity(&self) -> bool {
        self.previous_address
            .as_ref()
            .is_some_and(|address| !self.previous_address_verified || address != &self.address)
    }
}

/// Find the daemon installed beside the CLI or tray.
pub fn helper_executable() -> std::io::Result<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        const HELPER: &str = "/Library/PrivilegedHelperTools/org.rusttier.one";
        if std::path::Path::new(HELPER).is_file() {
            return Ok(HELPER.into());
        }
    }
    Ok(std::env::current_exe()?.with_file_name(if cfg!(windows) {
        "rusttier-one.exe"
    } else {
        "rusttier-one"
    }))
}
