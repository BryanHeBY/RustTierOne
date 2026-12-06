//! Register the bundled login launcher through macOS Service Management.

use std::io;
use std::process::Command;

use objc2_foundation::NSString;
use objc2_service_management::{SMAppService, SMAppServiceStatus};

use super::Status;

fn service() -> objc2::rc::Retained<SMAppService> {
    let name = NSString::from_str("org.rusttier.desktop.login.plist");
    // SAFETY: The argument is an owned NSString and this is the packaged agent name.
    unsafe { SMAppService::agentServiceWithPlistName(&name) }
}

pub(crate) fn status() -> io::Result<Status> {
    // SAFETY: The retained service remains live throughout the query.
    match unsafe { service().status() } {
        SMAppServiceStatus::Enabled => Ok(Status::On),
        SMAppServiceStatus::NotRegistered => Ok(Status::Off),
        SMAppServiceStatus::RequiresApproval => Ok(Status::ApprovalRequired),
        _ => Err(io::Error::new(
            io::ErrorKind::NotFound,
            "the bundled login item is unavailable",
        )),
    }
}

pub(crate) fn set(enabled: bool) -> io::Result<()> {
    let state = status()?;
    let service = service();
    // SAFETY: Registration uses the current session and the retained service.
    let result = unsafe {
        match (enabled, state) {
            (true, Status::Off) => service.registerAndReturnError(),
            (false, Status::On | Status::ApprovalRequired) => service.unregisterAndReturnError(),
            _ => Ok(()),
        }
    };
    result.map_err(|error| io::Error::other(error.to_string()))
}

pub(crate) fn open_settings() {
    // SAFETY: Invoked by the UI thread in the user's desktop session.
    unsafe { SMAppService::openSystemSettingsLoginItems() };
}

pub(crate) fn launch_tray() -> io::Result<()> {
    let executable = std::env::current_exe()?;
    let bundle = executable
        .ancestors()
        .nth(3)
        .filter(|path| path.extension().is_some_and(|ext| ext == "app"))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "the desktop application bundle is unavailable",
            )
        })?;
    // Hand off the GUI to Launch Services so unregistering the agent does not close it.
    let outcome = Command::new("/usr/bin/open")
        .args(["-g", "-j", "-a"])
        .arg(bundle)
        .args(["--args", "--tray"])
        .status()?;
    if !outcome.success() {
        return Err(io::Error::other(
            "could not open RustTierOne in the login session",
        ));
    }
    Ok(())
}
