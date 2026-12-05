//! Check for a live source and coordinate the installed service switch.

#[cfg(target_os = "linux")]
use std::{error::Error, path::Path};

#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub(super) use windows::{Switch, can_activate, source_running};

#[cfg(target_os = "linux")]
pub(super) fn source_running(source: &Path) -> Result<bool, Box<dyn Error>> {
    let systemd_running = std::process::Command::new("systemctl")
        .args(["is-active", "--quiet", "zerotier-one.service"])
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success());
    Ok(systemd_running || crate::lifecycle::migration_source_in_use(source)?)
}

#[cfg(target_os = "linux")]
pub(super) fn can_activate() -> Result<bool, Box<dyn Error>> {
    Ok(false)
}

#[cfg(target_os = "linux")]
pub(super) struct Switch;

#[cfg(target_os = "linux")]
impl Switch {
    pub fn begin(_activate: bool) -> Result<Self, Box<dyn Error>> {
        Ok(Self)
    }

    pub fn activate(&self, _destination: &Path, _address: &str) -> Result<(), Box<dyn Error>> {
        Ok(())
    }

    pub fn stop_destination(&self) -> Result<(), Box<dyn Error>> {
        Ok(())
    }

    pub fn restore(&self) -> Result<(), Box<dyn Error>> {
        Ok(())
    }
}
