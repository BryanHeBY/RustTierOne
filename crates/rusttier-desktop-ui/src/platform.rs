//! Adapt desktop service operations and browser launches to each host OS.

use std::error::Error;
use std::io;
#[cfg(windows)]
use std::path::Path;

#[cfg(windows)]
use rusttier_i18n::Language;
use rusttier_management_client::service::{self, Operation};

pub(crate) mod autostart;
#[cfg(unix)]
mod instance;
#[cfg(unix)]
pub(crate) use instance::Instance;
#[cfg(target_os = "linux")]
pub(crate) mod linux_access;
#[cfg(unix)]
pub(crate) mod migration;
#[cfg(windows)]
pub(crate) mod windows;
#[cfg(windows)]
pub(crate) use windows::Instance;

pub(crate) fn service_action(operation: Operation) -> Result<(), Box<dyn Error>> {
    let result = service::operate(operation);
    if !matches!(operation, Operation::Status)
        && result
            .as_ref()
            .is_err_and(|error| error.kind() == io::ErrorKind::PermissionDenied)
    {
        privilege_command(operation)?;
        return Ok(());
    }
    Ok(result.map(|_| ())?)
}

fn operation_argument(operation: Operation) -> &'static str {
    match operation {
        Operation::Status => "status",
        Operation::Start => "start",
        Operation::Stop => "stop",
        Operation::Restart => "restart",
        Operation::Enable => "enable",
        Operation::Disable => "disable",
    }
}

#[cfg(target_os = "linux")]
fn privilege_command(operation: Operation) -> io::Result<()> {
    use std::process::Command;
    let output = Command::new("/usr/bin/pkexec")
        .args([
            "--disable-internal-agent",
            "/usr/bin/rusttier-cli",
            "service",
            operation_argument(operation),
        ])
        .output()?;
    if !output.status.success() {
        if output.status.code() == Some(126) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "administrator authorization canceled",
            ));
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(io::Error::other(if stderr.trim().is_empty() {
            "the authorized service operation failed".into()
        } else {
            stderr.trim().to_owned()
        }));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn privilege_command(operation: Operation) -> io::Result<()> {
    use std::process::Command;
    let argument = operation_argument(operation);
    let status = Command::new("/usr/bin/osascript")
        .args(["-e", &format!(r#"do shell script "/usr/local/bin/rusttier-cli service {argument}" with administrator privileges"#)])
        .status()?;
    if !status.success() {
        return Err(io::Error::other("service operation was declined or failed"));
    }
    Ok(())
}

#[cfg(windows)]
fn privilege_command(operation: Operation) -> io::Result<()> {
    windows::elevate(&format!(
        "--service-action {}",
        operation_argument(operation)
    ))
}

pub(crate) fn open_login(raw: &str) -> io::Result<()> {
    let url =
        url::Url::parse(raw).map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    let loopback = match url.host() {
        Some(url::Host::Ipv4(address)) => address.is_loopback(),
        Some(url::Host::Ipv6(address)) => address.is_loopback(),
        _ => false,
    };
    let allowed = url.scheme() == "https" || (url.scheme() == "http" && loopback);
    if !allowed
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || raw.chars().any(char::is_control)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unsupported sign-in URL",
        ));
    }
    open::that_detached(url.as_str())
}

#[cfg(windows)]
pub(crate) fn authorize(state: &Path, language: Language) -> io::Result<()> {
    windows::authorize(state, language)
}

#[cfg(windows)]
pub(crate) fn import(state: &Path, language: Language, source: Option<&Path>) -> io::Result<()> {
    windows::import(state, language, source)
}
