//! Inspect and control the installed RustTier system service.

use std::fmt;
use std::io;

use serde::Serialize;

#[cfg(target_os = "linux")]
#[path = "service/systemd.rs"]
mod platform;
#[cfg(target_os = "macos")]
#[path = "service/launchd.rs"]
mod platform;
#[cfg(windows)]
pub mod scm;
#[cfg(windows)]
use scm as platform;

/// The registered Windows service name used by the installer and daemon.
pub const WINDOWS_SERVICE_NAME: &str = "RustTierOneService";
/// The systemd unit installed by Linux packages.
pub const SYSTEMD_UNIT: &str = "rusttier-one.service";
/// The launchd label installed by the macOS package.
pub const LAUNCHD_LABEL: &str = "org.rusttier.one";

/// An operation on the installed system service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    /// Read the service manager's current state.
    Status,
    /// Start the registered service.
    Start,
    /// Stop the service without removing its registration.
    Stop,
    /// Stop and start the registered service.
    Restart,
    /// Start the service automatically at boot, without starting it now.
    Enable,
    /// Use manual startup, without stopping the current service.
    Disable,
}

/// The system service's startup policy, independent of its running state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum StartupPolicy {
    /// The configured service starts at boot.
    Automatic,
    /// The service can be started manually.
    Manual,
    /// An administrator disabled or masked the service itself.
    Disabled,
    /// The service is not installed.
    NotInstalled,
    /// The platform could not classify the configured policy.
    Unknown,
}

impl fmt::Display for StartupPolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Automatic => "automatic",
            Self::Manual => "manual",
            Self::Disabled => "disabled",
            Self::NotInstalled => "not-installed",
            Self::Unknown => "unknown",
        })
    }
}

/// The service manager's observed state, independent of overlay connectivity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Status {
    /// This system has no registered RustTier service.
    NotInstalled,
    /// Registered but stopped.
    Stopped,
    /// Starting or reloading.
    Starting,
    /// Running under the service manager.
    Running,
    /// Stopping.
    Stopping,
    /// The service is paused.
    Paused,
    /// The service manager reports a failure.
    Failed,
    /// The state could not be classified.
    Unknown,
}

impl fmt::Display for Status {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::NotInstalled => "not-installed",
            Self::Stopped => "stopped",
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Stopping => "stopping",
            Self::Paused => "paused",
            Self::Failed => "failed",
            Self::Unknown => "unknown",
        })
    }
}

/// Perform a local service operation without contacting the daemon HTTP API.
///
/// This can block while the platform starts or stops the service. Call it
/// from a worker thread when invoked by a desktop UI.
pub fn operate(operation: Operation) -> io::Result<Status> {
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    return platform::operate(operation);

    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = operation;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "system service management is unavailable on this platform",
        ))
    }
}

/// Read the startup policy from the same local service manager.
pub fn startup_policy() -> io::Result<StartupPolicy> {
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    return platform::startup_policy();

    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "system service management is unavailable on this platform",
    ))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn command_error(program: &str, output: &std::process::Output) -> io::Error {
    io::Error::other(format!(
        "{program} exited with {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    ))
}
