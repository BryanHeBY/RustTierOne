//! Run in the foreground under launchd and identify a possible state directory owner.

use std::ffi::OsStr;
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use super::DiscoveryOwner;

pub struct Startup;

impl Startup {
    pub fn ready(&mut self) {}
}

pub(super) fn discovery_owner(home: &Path, pid_file: &str) -> io::Result<DiscoveryOwner> {
    let file = match crate::credentials::open_nofollow(&home.join(pid_file)) {
        Ok(file) if file.metadata()?.is_file() => file,
        Ok(_) => return Err(io::ErrorKind::InvalidData.into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(DiscoveryOwner::Stale),
        Err(error) => return Err(error),
    };
    let mut record = Vec::new();
    file.take(32).read_to_end(&mut record)?;
    let Some(pid) = std::str::from_utf8(&record)
        .ok()
        .and_then(|record| record.trim().parse::<i32>().ok())
        .filter(|pid| *pid > 0)
    else {
        return Ok(DiscoveryOwner::Stale);
    };
    // SAFETY: Signal zero only checks whether the process exists.
    if unsafe { libc::kill(pid, 0) } == -1 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ESRCH) {
            return Ok(DiscoveryOwner::Stale);
        }
        if error.raw_os_error() != Some(libc::EPERM) {
            return Err(error);
        }
    }
    let mut path = [0u8; 4096];
    // SAFETY: The output buffer is writable for the supplied size.
    let len = unsafe { libc::proc_pidpath(pid, path.as_mut_ptr().cast(), path.len() as u32) };
    let Some(len) = usize::try_from(len)
        .ok()
        .filter(|len| (1..path.len()).contains(len))
    else {
        return Ok(DiscoveryOwner::Unknown(pid as u32));
    };
    let name = Path::new(OsStr::from_bytes(&path[..len])).file_name();
    Ok(if name == Some(OsStr::new("zerotier-one")) {
        DiscoveryOwner::Active(pid as u32)
    } else if name == Some(OsStr::new("rusttier-one")) && pid as u32 != std::process::id() {
        DiscoveryOwner::Unknown(pid as u32)
    } else {
        DiscoveryOwner::Stale
    })
}
