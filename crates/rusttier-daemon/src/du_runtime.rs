//! Optional fail-closed foreground ownership for a DroidUnit-managed RT node.
//! No use by the normal standalone KSU distribution.
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use tokio::net::UnixListener;

pub(crate) struct Generation {
    path: PathBuf,
    file: File,
}
impl Generation {
    pub(crate) fn acquire(home: &Path) -> io::Result<Self> {
        private_dir(home)?;
        let path = home.join("droidunit.generation");
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)?;
        let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
        writeln!(file, "boot_id={}\npid={}", boot.trim(), std::process::id())?;
        file.sync_all()?;
        File::open(home)?.sync_all()?;
        Ok(Self { path, file })
    }
    pub(crate) fn complete(self) -> io::Result<()> {
        let original = self.file.metadata()?;
        let live = fs::symlink_metadata(&self.path)?;
        if !live.is_file() || live.dev() != original.dev() || live.ino() != original.ino() {
            return Err(io::Error::other("DU generation marker was replaced"));
        }
        fs::remove_file(&self.path)?;
        File::open(self.path.parent().expect("generation parent"))?.sync_all()
    }
}

fn private_dir(path: &Path) -> io::Result<()> {
    let md = fs::symlink_metadata(path)?;
    if !path.is_absolute()
        || path.canonicalize()? != path
        || !md.is_dir()
        || md.uid() != unsafe { libc::geteuid() }
        || md.mode() & 0o777 != 0o700
    {
        return Err(io::Error::other(
            "DU directory must be canonical, owned and mode 0700",
        ));
    }
    Ok(())
}

pub(crate) struct ReadySocket {
    path: PathBuf,
    device: u64,
    inode: u64,
    task: Option<tokio::task::JoinHandle<()>>,
}
impl ReadySocket {
    pub(crate) fn bind(path: &Path) -> io::Result<Self> {
        let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        private_dir(parent)?;
        match fs::symlink_metadata(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Ok(_) => return Err(io::ErrorKind::AddrInUse.into()),
            Err(e) => return Err(e),
        }
        #[cfg(target_os = "android")]
        check_socket_label(parent)?;
        let listener = UnixListener::bind(path)?;
        let md = fs::symlink_metadata(path)?;
        let mut owned = Self {
            path: path.to_owned(),
            device: md.dev(),
            inode: md.ino(),
            task: None,
        };
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        #[cfg(target_os = "android")]
        label_socket(path)?;
        let actual = fs::symlink_metadata(path)?;
        if !actual.file_type().is_socket()
            || actual.ino() != owned.inode
            || actual.dev() != owned.device
            || actual.uid() != unsafe { libc::geteuid() }
            || actual.gid() != unsafe { libc::getegid() }
            || actual.mode() & 0o777 != 0o600
        {
            return Err(io::Error::other(
                "DU readiness socket changed during publication",
            ));
        }
        // Event-driven accept/drop; no periodic wake and no business protocol.
        owned.task = Some(tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        }));
        Ok(owned)
    }
}
impl Drop for ReadySocket {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
        if let Ok(md) = fs::symlink_metadata(&self.path)
            && md.file_type().is_socket()
            && md.dev() == self.device
            && md.ino() == self.inode
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(target_os = "android")]
const LABEL: &[u8] = b"u:object_r:rusttier_sock_file:s0\0";
#[cfg(target_os = "android")]
pub(crate) fn check_socket_label(path: &Path) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    let mut value = [0u8; 256];
    let size = unsafe {
        libc::lgetxattr(
            path.as_ptr(),
            c"security.selinux".as_ptr(),
            value.as_mut_ptr().cast(),
            value.len(),
        )
    };
    if size < 0 {
        return Err(io::Error::last_os_error());
    }
    let expected = LABEL.strip_suffix(&[0]).expect("label terminator");
    let observed = &value[..size as usize];
    if observed.strip_suffix(&[0]).unwrap_or(observed) != expected {
        return Err(io::Error::other("unexpected RT SELinux socket label"));
    }
    Ok(())
}
#[cfg(target_os = "android")]
pub(crate) fn label_socket(path: &Path) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let cpath = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    if unsafe {
        libc::lsetxattr(
            cpath.as_ptr(),
            c"security.selinux".as_ptr(),
            LABEL.as_ptr().cast(),
            LABEL.len(),
            0,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    check_socket_label(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn generation_abnormal_exit_refuses_replacement_and_clean_removes() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let home = dir.path().canonicalize().unwrap();
        let owner = Generation::acquire(&home).unwrap();
        assert!(Generation::acquire(&home).is_err());
        owner.complete().unwrap();
        let dirty = Generation::acquire(&home).unwrap();
        drop(dirty);
        assert!(Generation::acquire(&home).is_err());
    }
    #[tokio::test]
    async fn ready_socket_is_private_and_never_unlinks_foreign_replacement() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let p = dir.path().canonicalize().unwrap().join("ready.sock");
        let ready = ReadySocket::bind(&p).unwrap();
        assert_eq!(fs::symlink_metadata(&p).unwrap().mode() & 0o777, 0o600);
        assert!(ReadySocket::bind(&p).is_err());
        tokio::net::UnixStream::connect(&p).await.unwrap();
        fs::remove_file(&p).unwrap();
        fs::write(&p, b"replacement").unwrap();
        drop(ready);
        assert_eq!(fs::read(&p).unwrap(), b"replacement");
    }
}
