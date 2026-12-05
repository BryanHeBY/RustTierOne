//! Check for a live source and coordinate the installed service switch.

#[cfg(unix)]
use std::{error::Error, path::Path};

#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub(super) use windows::{Switch, can_activate, has_recovery, lock, recover, source_running};

#[cfg(target_os = "linux")]
pub(super) fn source_running(source: &Path) -> Result<bool, Box<dyn Error>> {
    let systemd_running = std::process::Command::new("systemctl")
        .args(["is-active", "--quiet", "zerotier-one.service"])
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success());
    Ok(systemd_running || crate::lifecycle::migration_source_in_use(source)?)
}

#[cfg(target_os = "macos")]
pub(super) fn source_running(source: &Path) -> Result<bool, Box<dyn Error>> {
    let running = std::process::Command::new("/bin/launchctl")
        .args(["print", "system/com.zerotier.one"])
        .output()
        .is_ok_and(|result| {
            result.status.success()
                && String::from_utf8_lossy(&result.stdout)
                    .lines()
                    .any(|line| line.trim() == "state = running")
        });
    Ok(running || crate::lifecycle::migration_source_in_use(source)?)
}

#[cfg(unix)]
pub(super) fn can_activate() -> Result<bool, Box<dyn Error>> {
    Ok(false)
}

#[cfg(unix)]
pub(super) struct Switch;

#[cfg(unix)]
pub(super) fn has_recovery(_home: &Path) -> std::io::Result<bool> {
    Ok(false)
}

#[cfg(unix)]
pub(super) struct Lock;

#[cfg(unix)]
pub(super) fn lock(_home: &Path) -> std::io::Result<Lock> {
    Ok(Lock)
}

#[cfg(unix)]
pub(super) fn recover(_home: &Path) -> Result<(), Box<dyn Error>> {
    Ok(())
}

#[cfg(unix)]
impl Switch {
    pub fn begin(
        _activate: bool,
        _home: &Path,
        _backup: Option<&Path>,
    ) -> Result<Self, Box<dyn Error>> {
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

    pub fn commit(&self) -> Result<(), Box<dyn Error>> {
        Ok(())
    }
}
