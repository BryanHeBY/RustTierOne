//! Keep one desktop process in the user's runtime directory and forward window requests.

use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const OPEN: &[u8] = b"open";
const STARTUP_TIMEOUT: Duration = Duration::from_secs(2);

pub(crate) struct Instance {
    _lock: File,
    activations: UnixDatagram,
    socket: PathBuf,
}

impl Instance {
    pub(crate) fn acquire(tray_only: bool) -> io::Result<Option<Self>> {
        // SAFETY: This reads the effective ID of the current process.
        let uid = unsafe { libc::geteuid() };
        let runtime = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute() && private_directory(path, uid))
            .unwrap_or_else(|| default_runtime(uid));
        let directory = runtime.join(format!("rto-{uid}"));
        match DirBuilder::new().mode(0o700).create(&directory) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        if !private_directory(&directory, uid) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "RustTierOne activation directory is not private",
            ));
        }
        Self::acquire_in(&directory, tray_only)
    }

    fn acquire_in(directory: &Path, tray_only: bool) -> io::Result<Option<Self>> {
        let socket = directory.join("desktop.sock");
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(directory.join("desktop.lock"))?;
        let deadline = Instant::now() + STARTUP_TIMEOUT;
        let notify = UnixDatagram::unbound()?;
        notify.set_nonblocking(true)?;
        loop {
            match lock.try_lock() {
                Ok(()) => {
                    match fs::remove_file(&socket) {
                        Ok(()) => {}
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        Err(error) => return Err(error),
                    }
                    let activations = UnixDatagram::bind(&socket)?;
                    let instance = Self {
                        _lock: lock,
                        activations,
                        socket,
                    };
                    instance.activations.set_nonblocking(true)?;
                    return Ok(Some(instance));
                }
                Err(TryLockError::Error(error)) => return Err(error),
                Err(TryLockError::WouldBlock) if tray_only => return Ok(None),
                Err(TryLockError::WouldBlock) => {}
            }
            match notify.send_to(OPEN, &socket) {
                Ok(_) => return Ok(None),
                Err(error) if Instant::now() >= deadline => return Err(error),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::NotFound
                            | io::ErrorKind::ConnectionRefused
                            | io::ErrorKind::WouldBlock
                    ) =>
                {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(error) => return Err(error),
            }
        }
    }

    pub(crate) fn take_open_request(&self) -> bool {
        let mut command = [0; 5];
        for _ in 0..16 {
            match self.activations.recv(&mut command) {
                Ok(count) if &command[..count] == OPEN => return true,
                Ok(_) => {}
                Err(_) => return false,
            }
        }
        false
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        // Remove the old socket while still holding the instance lock.
        let _ = fs::remove_file(&self.socket);
    }
}

fn private_directory(path: &Path, uid: u32) -> bool {
    path.symlink_metadata().is_ok_and(|metadata| {
        metadata.is_dir() && metadata.uid() == uid && metadata.mode() & 0o077 == 0
    })
}

#[cfg(target_os = "linux")]
fn default_runtime(uid: u32) -> PathBuf {
    let path = Path::new("/run/user").join(uid.to_string());
    if private_directory(&path, uid) {
        path
    } else {
        std::env::temp_dir()
    }
}

#[cfg(target_os = "macos")]
fn default_runtime(_: u32) -> PathBuf {
    std::env::temp_dir()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_tray_and_only_an_interactive_launch_requests_a_window() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        let primary = Instance::acquire_in(path, true).unwrap().unwrap();
        assert!(Instance::acquire_in(path, true).unwrap().is_none());
        assert!(!primary.take_open_request());
        assert!(Instance::acquire_in(path, false).unwrap().is_none());
        assert!(primary.take_open_request());
        assert!(!primary.take_open_request());
        drop(primary);
        assert!(Instance::acquire_in(path, true).unwrap().is_some());
    }

    #[test]
    fn a_stale_socket_does_not_block_the_next_tray() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        let stale = UnixDatagram::bind(path.join("desktop.sock")).unwrap();
        drop(stale);
        assert!(Instance::acquire_in(path, true).unwrap().is_some());
    }
}
