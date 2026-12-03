//! Track case-alias changes independently of ordinary atomic state-file writes.

#[cfg(any(target_os = "linux", target_os = "android"))]
mod platform {
    use std::fs::{self, File};
    use std::io::{self, Read};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    /// Nonblocking change notifications for an indexed state directory.
    pub struct StateDirectoryWatch {
        file: File,
        identity: (u64, u64),
    }

    impl StateDirectoryWatch {
        /// Start a watch before reading the initial directory snapshot.
        pub fn new(directory: &Path) -> io::Result<Self> {
            let metadata = fs::metadata(directory)?;
            let path = std::ffi::CString::new(directory.as_os_str().as_bytes())?;
            // SAFETY: inotify_init1 has no pointer arguments. A successful result is an owned fd.
            let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: fd was just opened and has no other owner.
            let file = unsafe { File::from_raw_fd(fd) };
            let mask = libc::IN_ONLYDIR
                | libc::IN_CREATE
                | libc::IN_DELETE
                | libc::IN_MOVED_FROM
                | libc::IN_MOVED_TO
                | libc::IN_DELETE_SELF
                | libc::IN_MOVE_SELF;
            // SAFETY: File owns the open fd and path is a live C string.
            if unsafe { libc::inotify_add_watch(file.as_raw_fd(), path.as_ptr(), mask) } < 0 {
                return Err(io::Error::last_os_error());
            }
            let identity = (metadata.dev(), metadata.ino());
            let watch = Self { file, identity };
            if !watch.watches(directory) {
                return Err(io::ErrorKind::NotFound.into());
            }
            Ok(watch)
        }

        /// Check that the path still names the watched directory.
        pub fn watches(&self, directory: &Path) -> bool {
            fs::metadata(directory)
                .is_ok_and(|metadata| (metadata.dev(), metadata.ino()) == self.identity)
        }

        /// Drain notifications and report a matching name change or lost events.
        pub fn changed(&mut self, mut matches: impl FnMut(&[u8]) -> bool) -> io::Result<bool> {
            const HEADER: usize = std::mem::size_of::<libc::inotify_event>();
            let mut buffer = [0u8; 4096];
            let mut changed = false;
            loop {
                let size = match self.file.read(&mut buffer) {
                    Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                    Ok(size) => size,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(changed),
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error),
                };
                let mut events = &buffer[..size];
                while events.len() >= HEADER {
                    // SAFETY: The complete native header fits in events. Its address
                    // need not be aligned and the header consists of integer fields.
                    let event = unsafe {
                        events
                            .as_ptr()
                            .cast::<libc::inotify_event>()
                            .read_unaligned()
                    };
                    let length = HEADER + event.len as usize;
                    let name = events
                        .get(HEADER..length)
                        .ok_or(io::ErrorKind::InvalidData)?;
                    if event.mask & (libc::IN_IGNORED | libc::IN_DELETE_SELF | libc::IN_MOVE_SELF)
                        != 0
                    {
                        return Err(io::ErrorKind::NotFound.into());
                    }
                    changed |= event.mask & libc::IN_Q_OVERFLOW != 0
                        || matches(name.split(|byte| *byte == 0).next().unwrap_or_default());
                    events = &events[length..];
                }
                if !events.is_empty() {
                    return Err(io::ErrorKind::InvalidData.into());
                }
            }
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod platform {
    use std::{io, path::Path};

    /// Directory notification placeholder on hosts that track metadata instead.
    pub struct StateDirectoryWatch;

    impl StateDirectoryWatch {
        /// Return an unsupported error so callers can use metadata checks.
        pub fn new(_: &Path) -> io::Result<Self> {
            Err(io::ErrorKind::Unsupported.into())
        }

        /// Report that there is no active directory watch.
        pub fn watches(&self, _: &Path) -> bool {
            false
        }

        /// Return an unsupported error because there are no notifications.
        pub fn changed(&mut self, _: impl FnMut(&[u8]) -> bool) -> io::Result<bool> {
            Err(io::ErrorKind::Unsupported.into())
        }
    }
}

pub use platform::StateDirectoryWatch;

/// Match legacy uppercase hexadecimal names for the indexed suffix.
pub fn is_state_alias(name: &[u8], suffix: &[u8]) -> bool {
    name.strip_suffix(suffix).is_some_and(|stem| {
        stem.len() == 16
            && stem.iter().all(u8::is_ascii_hexdigit)
            && stem.iter().any(u8::is_ascii_uppercase)
    })
}
