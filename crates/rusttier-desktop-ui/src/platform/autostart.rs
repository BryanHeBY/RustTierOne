//! Manage login startup for the desktop process in the current user's session.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Status {
    Off,
    On,
    #[cfg(target_os = "macos")]
    ApprovalRequired,
}

#[cfg(target_os = "linux")]
#[path = "autostart/linux.rs"]
mod host;
#[cfg(target_os = "macos")]
#[path = "autostart/macos.rs"]
mod host;
#[cfg(windows)]
#[path = "autostart/windows.rs"]
mod host;

#[cfg(target_os = "macos")]
pub(crate) use host::{launch_tray, open_settings};
pub(crate) use host::{set, status};
