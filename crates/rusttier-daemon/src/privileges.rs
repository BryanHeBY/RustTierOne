//! Select the Linux daemon account and retain capabilities needed by the service.

use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::{fs, io};

use nix::unistd::{User, geteuid, getuid, setgroups, setresgid, setresuid};
use rustix::thread::{CapabilitySet, CapabilitySets, capabilities, set_capabilities};

pub fn configure(home: &Path, requested: Option<&str>, keep_user: bool) -> io::Result<()> {
    if keep_user {
        return Ok(());
    }
    let root = getuid().is_root() && geteuid().is_root();
    let account = match requested {
        Some(_) if !root => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "switching to a service account requires a root launcher",
            ));
        }
        Some(name) => User::from_name(name)?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("service account {name} does not exist"),
            )
        })?,
        None if root => match state_account(home)? {
            Some(account) => account,
            None => return Ok(()),
        },
        None => return Ok(()),
    };
    switch_user(&account).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("could not start as {}: {error}", account.name),
        )
    })
}

fn state_account(home: &Path) -> io::Result<Option<User>> {
    let metadata = match fs::metadata(home) {
        Ok(metadata) if metadata.is_dir() && metadata.uid() != 0 => metadata,
        Ok(_) => return Ok(None),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    for name in ["rusttier-one", "zerotier-one"] {
        if let Some(account) = User::from_name(name)?
            && account.uid.as_raw() == metadata.uid()
        {
            return Ok(Some(account));
        }
    }
    Ok(None)
}

fn switch_user(account: &User) -> io::Result<()> {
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

fn set_prctl(option: libc::c_int, value: libc::c_ulong) -> io::Result<()> {
    // SAFETY: The prctl options used here accept a scalar integer value and
    // require trailing variadic arguments to be zeroed on 64-bit targets.
    let result = unsafe {
        libc::prctl(
            option,
            value,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn set_no_new_privs() -> io::Result<()> {
    set_prctl(libc::PR_SET_NO_NEW_PRIVS, 1)
}

fn set_dumpable(dumpable: bool) -> io::Result<()> {
    set_prctl(libc::PR_SET_DUMPABLE, libc::c_ulong::from(dumpable))
}

fn set_keepcaps(keepcaps: bool) -> io::Result<()> {
    set_prctl(libc::PR_SET_KEEPCAPS, libc::c_ulong::from(keepcaps))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prctl_reports_kernel_error_for_invalid_option() {
        assert_eq!(
            set_prctl(-1, 0).unwrap_err().raw_os_error(),
            Some(libc::EINVAL)
        );
    }
}
