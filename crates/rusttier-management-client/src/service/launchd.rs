//! Control the packaged macOS LaunchDaemon through launchctl's system domain.

use std::io;
use std::path::Path;
use std::process::{Command, Output};
use std::thread;
use std::time::{Duration, Instant};

use super::{LAUNCHD_LABEL, Operation, Status, command_error};

const PLIST: &str = "/Library/LaunchDaemons/org.rusttier.one.plist";
const TRANSITION_TIMEOUT: Duration = Duration::from_secs(25);
const TRANSITION_POLL: Duration = Duration::from_millis(250);

pub(super) fn operate(operation: Operation) -> io::Result<Status> {
    let service = format!("system/{LAUNCHD_LABEL}");
    let installed = Path::new(PLIST).try_exists()?;
    let current = query(&service)?;
    match operation {
        Operation::Status => {}
        Operation::Stop if current.is_none() => {}
        Operation::Stop => stop(&service)?,
        _ if !installed => {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "the RustTierOne LaunchDaemon is not installed",
            ));
        }
        Operation::Start if current == Some(Status::Running) => return Ok(Status::Running),
        Operation::Start => start(&service, current)?,
        Operation::Restart => {
            if current.is_some() {
                stop(&service)?;
            }
            start(&service, None)?;
        }
    }
    let status = if operation == Operation::Status {
        current
    } else {
        query(&service)?
    };
    Ok(status.unwrap_or(if installed {
        Status::Stopped
    } else {
        Status::NotInstalled
    }))
}

fn launchctl(arguments: &[&str]) -> io::Result<Output> {
    Command::new("/bin/launchctl")
        .env("LC_ALL", "C")
        .args(arguments)
        .output()
}

fn succeeded(output: Output) -> io::Result<()> {
    if output.status.success() {
        Ok(())
    } else {
        Err(command_error("launchctl", &output))
    }
}

fn missing(output: &Output) -> bool {
    output.status.code() == Some(113)
        || String::from_utf8_lossy(&output.stderr).contains("Could not find service")
}

fn query(service: &str) -> io::Result<Option<Status>> {
    let output = launchctl(&["print", service])?;
    if missing(&output) {
        return Ok(None);
    }
    if !output.status.success() {
        return Err(command_error("launchctl", &output));
    }
    let state = String::from_utf8_lossy(&output.stdout);
    Ok(Some(
        state
            .lines()
            .find_map(|line| line.trim().strip_prefix("state = "))
            .map_or(Status::Unknown, |value| match value {
                "running" => Status::Running,
                "spawn scheduled" | "spawning" => Status::Starting,
                "exiting" => Status::Stopping,
                "not running" => Status::Stopped,
                _ => Status::Unknown,
            }),
    ))
}

fn start(service: &str, current: Option<Status>) -> io::Result<()> {
    if current.is_some() {
        return succeeded(launchctl(&["kickstart", service])?);
    }

    let deadline = Instant::now() + TRANSITION_TIMEOUT;
    loop {
        let output = launchctl(&["bootstrap", "system", PLIST])?;
        // bootout removes the job from print before launchd releases its label.
        // A bootstrap during that interval reports EIO.
        if output.status.code() != Some(5) || Instant::now() >= deadline {
            return succeeded(output);
        }
        thread::sleep(TRANSITION_POLL);
    }
}

fn stop(service: &str) -> io::Result<()> {
    let output = launchctl(&["bootout", service])?;
    if !missing(&output) {
        succeeded(output)?;
    }
    let deadline = Instant::now() + TRANSITION_TIMEOUT;
    while query(service)?.is_some() {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "launchd did not remove the RustTierOne job",
            ));
        }
        thread::sleep(TRANSITION_POLL);
    }
    Ok(())
}
