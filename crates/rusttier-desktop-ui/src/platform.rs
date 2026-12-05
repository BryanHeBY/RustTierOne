//! Adapt desktop service operations and browser launches to each host OS.

use std::error::Error;
use std::io;
#[cfg(windows)]
use std::path::Path;

#[cfg(windows)]
use rusttier_i18n::Language;
use rusttier_management_client::service::{self, Operation};

#[cfg(unix)]
pub(crate) mod migration;
#[cfg(windows)]
pub(crate) mod windows;

pub(crate) fn service_action(operation: Operation) -> Result<(), Box<dyn Error>> {
    let result = service::operate(operation);
    if !matches!(operation, Operation::Status) && result.is_err() {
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
    }
}

#[cfg(target_os = "linux")]
fn privilege_command(operation: Operation) -> io::Result<()> {
    use std::process::Command;
    let status = Command::new("/usr/bin/pkexec")
        .args([
            "/usr/bin/rusttier-cli",
            "service",
            operation_argument(operation),
        ])
        .status()?;
    if !status.success() {
        return Err(io::Error::other("service operation was declined or failed"));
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

pub(crate) fn open_login(url: &str) -> io::Result<()> {
    let allowed = url.starts_with("https://")
        || url.starts_with("http://127.0.0.1:")
        || url.starts_with("http://[::1]:");
    if !allowed || url.chars().any(char::is_control) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unsupported sign-in URL",
        ));
    }
    open::that_detached(url)
}

#[cfg(windows)]
pub(crate) fn authorize(state: &Path, language: Language) -> io::Result<()> {
    windows::authorize(state, language)
}

#[cfg(windows)]
pub(crate) fn import(state: &Path, language: Language) -> io::Result<()> {
    windows::import(state, language)
}
