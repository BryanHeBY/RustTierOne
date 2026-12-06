//! Inspect Linux desktop group membership and request an explicit administrator grant.

use std::io;
use std::process::{Command, Stdio};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Access {
    NeedsGrant,
    NeedsNewSession,
    Denied,
}

pub(crate) fn access() -> Access {
    inspect().unwrap_or(Access::Denied)
}

pub(crate) fn pending_group_membership() -> Option<Access> {
    inspect().filter(|access| *access != Access::Denied)
}

fn inspect() -> Option<Access> {
    let group = command("/usr/bin/getent", &["group", "rusttier"])?;
    let gid: u32 = group.split(':').nth(2)?.parse().ok()?;
    let current = command("/usr/bin/id", &["-G"])?;
    let username = command("/usr/bin/id", &["-un"])?;
    let assigned = command("/usr/bin/id", &["-G", "--", username.trim()])?;
    Some(classify(gid, &current, &assigned))
}

fn command(program: &str, arguments: &[&str]) -> Option<String> {
    let output = Command::new(program).args(arguments).output().ok()?;
    output.status.success().then_some(())?;
    String::from_utf8(output.stdout).ok()
}

fn classify(gid: u32, current: &str, assigned: &str) -> Access {
    let has_group = |ids: &str| ids.split_whitespace().any(|id| id.parse() == Ok(gid));
    if has_group(current) {
        Access::Denied
    } else if has_group(assigned) {
        Access::NeedsNewSession
    } else {
        Access::NeedsGrant
    }
}

pub(crate) fn grant() -> io::Result<()> {
    let status = Command::new("/usr/bin/pkexec")
        .args([
            "--disable-internal-agent",
            "/usr/lib/rusttier/grant-desktop-access",
        ])
        .stdin(Stdio::null())
        .status()?;
    match status.code() {
        Some(0) => Ok(()),
        Some(126) => Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "authorization canceled",
        )),
        _ => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "administrator authorization failed",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_a_new_grant_from_a_stale_desktop_session() {
        assert_eq!(classify(201, "20 1201", "20 1201"), Access::NeedsGrant);
        assert_eq!(
            classify(201, "20 1201", "20 1201 201"),
            Access::NeedsNewSession
        );
        assert_eq!(classify(201, "201 20", "20 201"), Access::Denied);
    }
}
