//! Optional fail-closed foreground ownership for a DroidUnit-managed RT node.
//! No use by the normal standalone KSU distribution.
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use tokio::net::UnixListener;

const FRESH_MARKER: &str = "droidunit.fresh";
const FRESH_CONTENT: &[u8] = b"rusttier-one-du-fresh-v1\n";
const STATE_RECORD_CONTENT: &[u8] = b"rusttier-one-du-state-v1\n";
fn state_record(home: &Path) -> io::Result<PathBuf> {
    let mut name = home
        .file_name()
        .ok_or(io::ErrorKind::InvalidInput)?
        .to_os_string();
    name.push(".du-provisioned");
    Ok(home.with_file_name(name))
}
fn verify_state_record(home: &Path) -> io::Result<()> {
    let path = state_record(home)?;
    let mut record = private_file(&path)?;
    let mut value = Vec::new();
    (&mut record).take(128).read_to_end(&mut value)?;
    if value != STATE_RECORD_CONTENT {
        return Err(io::Error::other("invalid DU state provisioning record"));
    }
    record.sync_all()?;
    File::open(path.parent().expect("state record parent"))?.sync_all()
}

/// A native boot provider may issue this one-time permission only for an
/// atomically new private state directory. Existing/partial states never get it.
pub(crate) struct FreshPermit {
    path: PathBuf,
    file: File,
}

fn private_file(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let md = file.metadata()?;
    if !md.is_file()
        || md.uid() != unsafe { libc::geteuid() }
        || md.gid() != unsafe { libc::getegid() }
        || md.mode() & 0o777 != 0o600
        || md.nlink() != 1
    {
        return Err(io::Error::other("unsafe DU private state file"));
    }
    Ok(file)
}
fn exact_fresh_entries(home: &Path) -> io::Result<()> {
    let mut actual = std::collections::BTreeSet::new();
    for entry in fs::read_dir(home)? {
        let name = entry?.file_name();
        actual.insert(
            name.into_string()
                .map_err(|_| io::Error::other("invalid fresh state filename"))?,
        );
    }
    let expected =
        std::collections::BTreeSet::from(["ksu.conf".to_owned(), FRESH_MARKER.to_owned()]);
    if actual != expected {
        return Err(io::Error::other("fresh RT state is not pristine"));
    }
    Ok(())
}
impl FreshPermit {
    pub(crate) fn classify(home: &Path) -> io::Result<Option<Self>> {
        private_dir(home)?;
        verify_state_record(home)?;
        let _ = private_file(&home.join("ksu.conf"))?;
        match fs::symlink_metadata(home.join("droidunit.generation")) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Ok(_) => {
                return Err(io::Error::other(
                    "dirty DU generation; manual recovery required",
                ));
            }
            Err(e) => return Err(e),
        }
        let path = home.join(FRESH_MARKER);
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                for name in ["identity.secret", "identity.public"] {
                    if private_file(&home.join(name))?.metadata()?.len() == 0 {
                        return Err(io::Error::other("partial RT identity refused"));
                    }
                }
                return Ok(None);
            }
            Err(e) => return Err(e),
            Ok(_) => {}
        }
        exact_fresh_entries(home)?;
        let mut file = private_file(&path)?;
        let mut value = Vec::new();
        (&mut file).take(128).read_to_end(&mut value)?;
        if value != FRESH_CONTENT {
            return Err(io::Error::other("invalid one-time DU provisioning marker"));
        }
        Ok(Some(Self { path, file }))
    }
    pub(crate) fn consume(self, newly_opened: bool) -> io::Result<()> {
        if !newly_opened {
            return Err(io::Error::other("fresh state unexpectedly already locked"));
        }
        let parent = self.path.parent().expect("fresh parent");
        // Generation guard is created before this consume, update expected set
        // via explicit check of all three expected files plus owned generation.
        let expected = std::collections::BTreeSet::from([
            "ksu.conf".to_owned(),
            FRESH_MARKER.to_owned(),
            ".rusttier.lock".to_owned(),
            "droidunit.generation".to_owned(),
        ]);
        let actual: std::collections::BTreeSet<_> = fs::read_dir(parent)?
            .map(|entry| {
                entry.and_then(|entry| {
                    entry
                        .file_name()
                        .into_string()
                        .map_err(|_| io::Error::other("invalid fresh filename"))
                })
            })
            .collect::<io::Result<_>>()?;
        if actual != expected {
            return Err(io::Error::other("fresh RT state changed while claiming"));
        }
        let original = self.file.metadata()?;
        let current = private_file(&self.path)?.metadata()?;
        if original.dev() != current.dev() || original.ino() != current.ino() {
            return Err(io::Error::other("fresh permit replaced"));
        }
        fs::remove_file(&self.path)?;
        File::open(parent)?.sync_all()
    }
}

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
        #[cfg(target_os = "android")]
        return Self::bind_with_labels(path, check_socket_label, label_socket);
        #[cfg(not(target_os = "android"))]
        Self::bind_with_labels(path, |_| Ok(()), |_| Ok(()))
    }

    fn bind_with_labels(
        path: &Path,
        check_parent_label: impl FnOnce(&Path) -> io::Result<()>,
        apply_socket_label: impl FnOnce(&Path) -> io::Result<()>,
    ) -> io::Result<Self> {
        let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        private_dir(parent)?;
        match fs::symlink_metadata(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Ok(_) => return Err(io::ErrorKind::AddrInUse.into()),
            Err(e) => return Err(e),
        }
        check_parent_label(parent)?;
        let listener = UnixListener::bind(path)?;
        let md = fs::symlink_metadata(path)?;
        let mut owned = Self {
            path: path.to_owned(),
            device: md.dev(),
            inode: md.ino(),
            task: None,
        };
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        apply_socket_label(path)?;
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
    fn fixture_private_file(path: &Path, bytes: &[u8]) {
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    #[tokio::test]
    async fn fresh_permit_is_one_time_and_partial_identity_never_replaced() {
        use rusttier::{DirectoryStateStore, StateKey, StateStore};
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let home = dir.path().canonicalize().unwrap().join("state");
        fs::create_dir(&home).unwrap();
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
        fixture_private_file(&home.join("ksu.conf"), b"default");
        assert!(
            FreshPermit::classify(&home).is_err(),
            "missing external provisioning record"
        );
        fixture_private_file(&state_record(&home).unwrap(), STATE_RECORD_CONTENT);
        assert!(
            FreshPermit::classify(&home).is_err(),
            "missing state has no permit"
        );
        fixture_private_file(&home.join(FRESH_MARKER), FRESH_CONTENT);
        fixture_private_file(&home.join("foreign"), b"unexpected");
        assert!(
            FreshPermit::classify(&home).is_err(),
            "non-pristine state rejected"
        );
        fs::remove_file(home.join("foreign")).unwrap();
        let permit = FreshPermit::classify(&home).unwrap().unwrap();
        let (mut store, newly_opened) =
            DirectoryStateStore::open_with_initialization_status(&home).unwrap();
        let generation = Generation::acquire(&home).unwrap();
        permit.consume(newly_opened).unwrap();
        assert!(!home.join(FRESH_MARKER).exists());
        assert!(
            FreshPermit::classify(&home).is_err(),
            "dirty generation blocks an incomplete first startup"
        );
        crate::vault::initialize_du_identity(&mut store)
            .await
            .unwrap();
        let secret =
            zeroize::Zeroizing::new(store.load(StateKey::IdentitySecret).unwrap().unwrap());
        let public = store.load(StateKey::IdentityPublic).unwrap().unwrap();
        assert!(
            crate::vault::initialize_du_identity(&mut store)
                .await
                .is_err()
        );
        assert_eq!(
            store.load(StateKey::IdentitySecret).unwrap().unwrap(),
            *secret
        );
        generation.complete().unwrap();
        assert!(FreshPermit::classify(&home).unwrap().is_none());
        store
            .save(StateKey::IdentityPublic, Some(b"corrupt"))
            .unwrap();
        assert!(crate::vault::validate_du_identity(&mut store).is_err());
        assert_eq!(
            store.load(StateKey::IdentitySecret).unwrap().unwrap(),
            *secret
        );
        store.save(StateKey::IdentityPublic, Some(&public)).unwrap();
        crate::vault::validate_du_identity(&mut store).unwrap();
        store.save(StateKey::IdentityPublic, None).unwrap();
        assert!(FreshPermit::classify(&home).is_err());
    }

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
        // Bionic SDK tests also run under a regular Linux chroot/QEMU, not
        // under Android KSU SELinux. Exercise the same lifecycle with explicit
        // fixture label operations; the production Android entry always uses
        // real xattr inspection and relabeling.
        let ready = ReadySocket::bind_with_labels(
            &p,
            |parent| {
                assert_eq!(parent, p.parent().unwrap());
                assert!(!p.exists(), "parent checked before publication");
                Ok(())
            },
            |socket| {
                assert_eq!(socket, p);
                assert_eq!(fs::symlink_metadata(socket)?.mode() & 0o777, 0o600);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(fs::symlink_metadata(&p).unwrap().mode() & 0o777, 0o600);
        assert!(ReadySocket::bind_with_labels(&p, |_| Ok(()), |_| Ok(())).is_err());
        tokio::net::UnixStream::connect(&p).await.unwrap();
        fs::remove_file(&p).unwrap();
        fs::write(&p, b"replacement").unwrap();
        drop(ready);
        assert_eq!(fs::read(&p).unwrap(), b"replacement");
    }

    #[tokio::test]
    async fn ready_socket_label_errors_fail_closed_and_remove_only_owned_socket() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let p = dir.path().canonicalize().unwrap().join("ready.sock");
        assert!(
            ReadySocket::bind_with_labels(
                &p,
                |_| Err(io::ErrorKind::PermissionDenied.into()),
                |_| panic!("must not label after rejecting parent"),
            )
            .is_err()
        );
        assert!(!p.exists());
        assert!(
            ReadySocket::bind_with_labels(
                &p,
                |_| Ok(()),
                |socket| {
                    assert_eq!(fs::symlink_metadata(socket)?.mode() & 0o777, 0o600);
                    Err(io::ErrorKind::PermissionDenied.into())
                },
            )
            .is_err()
        );
        assert!(!p.exists(), "failed label removes the exact owned socket");
    }

    #[cfg(target_os = "android")]
    #[tokio::test]
    async fn android_ready_socket_rejects_unlabeled_parent() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let p = dir.path().canonicalize().unwrap().join("ready.sock");
        assert!(
            check_socket_label(p.parent().unwrap()).is_err(),
            "ordinary test tempdir must not claim RT custom SELinux type"
        );
        assert!(ReadySocket::bind(&p).is_err());
        assert!(!p.exists(), "real Android entry refuses publication");
    }
}
