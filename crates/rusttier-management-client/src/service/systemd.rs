//! Use systemd's system instance to control the installed Linux daemon.

use std::io;
use std::process::{Command, Output};

use super::{Operation, SYSTEMD_UNIT, Status, command_error};

pub(super) fn operate(operation: Operation) -> io::Result<Status> {
    let command = match operation {
        Operation::Status => return status(),
        Operation::Start => "start",
        Operation::Stop if status()? == Status::NotInstalled => return Ok(Status::NotInstalled),
        Operation::Stop => "stop",
        Operation::Restart => "restart",
    };
    let output = systemctl(&[command, SYSTEMD_UNIT])?;
    if !output.status.success() {
        return Err(command_error("systemctl", &output));
    }
    status()
}

fn systemctl(arguments: &[&str]) -> io::Result<Output> {
    Command::new("systemctl")
        .args(["--system", "--no-pager"])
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
