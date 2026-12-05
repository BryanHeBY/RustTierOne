//! Use systemd's system instance to control the installed Linux daemon.

use std::io;
use std::process::{Command, Output};

use super::{Operation, SYSTEMD_UNIT, StartupPolicy, Status, command_error};

pub(super) fn operate(operation: Operation) -> io::Result<Status> {
    let command = match operation {
        Operation::Status => return status(),
        Operation::Start => "start",
        Operation::Stop if status()? == Status::NotInstalled => return Ok(Status::NotInstalled),
        Operation::Stop => "stop",
        Operation::Restart => "restart",
        Operation::Enable | Operation::Disable => {
            if !matches!(
                startup_policy()?,
                StartupPolicy::Automatic | StartupPolicy::Manual
            ) {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "the systemd unit must be installed and configurable",
                ));
            }
            if operation == Operation::Enable {
                "enable"
            } else {
                "disable"
            }
        }
    };
    let output = systemctl(&[command, SYSTEMD_UNIT])?;
    if !output.status.success() {
        let message = String::from_utf8_lossy(&output.stderr);
        if message.contains("Interactive authentication required")
            || message.contains("Access denied")
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                message.trim().to_owned(),
            ));
        }
        return Err(command_error("systemctl", &output));
    }
    status()
}

fn systemctl(arguments: &[&str]) -> io::Result<Output> {
    Command::new("systemctl")
        .env("LC_ALL", "C")
        .args(["--system", "--no-pager", "--no-ask-password"])
        .args(arguments)
        .output()
}

fn status() -> io::Result<Status> {
    let output = systemctl(&["show", "--property=LoadState,ActiveState", SYSTEMD_UNIT])?;
    let properties = String::from_utf8_lossy(&output.stdout);
    if properties.lines().any(|line| line == "LoadState=not-found") {
        return Ok(Status::NotInstalled);
    }
    if !output.status.success() {
        return Err(command_error("systemctl", &output));
    }
    Ok(properties
        .lines()
        .find_map(|line| line.strip_prefix("ActiveState="))
        .map_or(Status::Unknown, active_state))
}

pub(super) fn startup_policy() -> io::Result<StartupPolicy> {
    let output = systemctl(&["show", "--property=LoadState,UnitFileState", SYSTEMD_UNIT])?;
    let properties = String::from_utf8_lossy(&output.stdout);
    if properties.lines().any(|line| line == "LoadState=not-found") {
        return Ok(StartupPolicy::NotInstalled);
    }
    if !output.status.success() {
        return Err(command_error("systemctl", &output));
    }
    Ok(properties
        .lines()
        .find_map(|line| line.strip_prefix("UnitFileState="))
        .map_or(StartupPolicy::Unknown, unit_file_state))
}

fn unit_file_state(state: &str) -> StartupPolicy {
    match state {
        "enabled" => StartupPolicy::Automatic,
        // Runtime enablement disappears at boot.
        "disabled" | "enabled-runtime" | "linked" | "linked-runtime" => StartupPolicy::Manual,
        "masked" | "masked-runtime" => StartupPolicy::Disabled,
        _ => StartupPolicy::Unknown,
    }
}

fn active_state(state: &str) -> Status {
    match state {
        "active" => Status::Running,
        "activating" | "reloading" | "refreshing" => Status::Starting,
        "deactivating" => Status::Stopping,
        "failed" | "maintenance" => Status::Failed,
        "inactive" => Status::Stopped,
        _ => Status::Unknown,
    }
}
