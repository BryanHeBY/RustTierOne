use std::{fs, io};

use nix::sys::prctl::{set_dumpable, set_keepcaps, set_no_new_privs};
use nix::unistd::{User, geteuid, getuid, setgroups, setresgid, setresuid};
use rustix::thread::{CapabilitySet, CapabilitySets, capabilities, set_capabilities};

pub fn switch_user(name: &str) -> io::Result<()> {
    if !getuid().is_root() || !geteuid().is_root() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "switching to a service account requires a root launcher",
        ));
    }
    let account = User::from_name(name)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "service account does not exist"))?;
    if account.uid.is_root() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the service account must have a non-root UID",
        ));
    }

    // Linux capabilities and no-new-privileges are per-thread. All workers
    // must start after this transition so they inherit the same credentials.
    if fs::read_dir("/proc/self/task")?
        .nth(1)
        .transpose()?
        .is_some()
    {
        return Err(io::Error::other(
            "service credentials must be set before starting any threads",
        ));
    }
    let current = capabilities(None)?;
    let network = current.permitted
        & (CapabilitySet::NET_ADMIN | CapabilitySet::NET_RAW | CapabilitySet::NET_BIND_SERVICE);
    let switching = current.permitted & (CapabilitySet::SETUID | CapabilitySet::SETGID);
    set_no_new_privs()?;
    set_dumpable(false)?;
    set_keepcaps(true)?;
    set_capabilities(
        None,
        CapabilitySets {
            effective: current.effective & (network | switching),
            permitted: network | switching,
            inheritable: CapabilitySet::empty(),
        },
    )?;
    setgroups(&[])?;
    setresgid(account.gid, account.gid, account.gid)?;
    setresuid(account.uid, account.uid, account.uid)?;
    set_capabilities(
        None,
        CapabilitySets {
            effective: network,
            permitted: network,
            inheritable: CapabilitySet::empty(),
        },
    )?;
    set_keepcaps(false)?;
    set_dumpable(false)?;
    Ok(())
}
