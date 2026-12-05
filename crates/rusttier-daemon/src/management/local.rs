//! Own the permissions-controlled Unix socket used by the desktop app.

use std::fs::{self, DirBuilder, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use tokio::net::{UnixListener, UnixStream};

pub(super) struct LocalListener {
    listener: UnixListener,
    path: PathBuf,
}

impl LocalListener {
    pub(super) fn bind(path: &Path) -> io::Result<Self> {
        let parent = path
            .parent()
            .filter(|path| path.is_absolute())
            .ok_or(io::ErrorKind::InvalidInput)?;
        // SAFETY: These libc calls return the effective IDs of this process.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        match DirBuilder::new().mode(0o750).create(parent) {
            Ok(()) => {
                if parent.metadata()?.gid() != gid {
                    std::os::unix::fs::chown(parent, None, Some(gid))?;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        let directory = fs::symlink_metadata(parent)?;
        if !directory.is_dir()
            || directory.uid() != uid
            || directory.gid() != gid
            || directory.mode() & 0o027 != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "management socket directory must be owned by the service and have mode 0750 or stricter",
            ));
        }
        match fs::symlink_metadata(path) {
            Ok(entry) if entry.file_type().is_socket() && entry.uid() == uid => {
                match std::os::unix::net::UnixStream::connect(path) {
                    Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                        fs::remove_file(path)?;
                    }
                    Err(error) => return Err(error),
                    Ok(_) => return Err(io::ErrorKind::AddrInUse.into()),
                }
            }
            Ok(_) => return Err(io::ErrorKind::AlreadyExists.into()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let active = Self {
            listener: UnixListener::bind(path)?,
            path: path.to_owned(),
        };
        if path.metadata()?.gid() != gid {
            std::os::unix::fs::chown(path, None, Some(gid))?;
        }
        fs::set_permissions(path, Permissions::from_mode(0o660))?;
        Ok(active)
    }

    pub(super) async fn accept(&self) -> UnixStream {
        loop {
            match self.listener.accept().await {
                Ok((stream, _)) => return stream,
                Err(error) => {
                    eprintln!("rusttier-one management socket accept: {error}");
                    tokio::time::sleep(super::LISTENER_RETRY_DELAY).await;
                }
            }
        }
    }
}

impl Drop for LocalListener {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}
