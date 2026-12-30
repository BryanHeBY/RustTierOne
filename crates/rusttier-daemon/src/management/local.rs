//! Own the permissions-controlled Unix socket used by local desktop and mobile clients.

use std::collections::BTreeSet;
use std::fs::{self, DirBuilder, Permissions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt, lchown};
use std::path::{Path, PathBuf};

use tokio::net::{UnixListener, UnixStream};

const MAX_ALLOWED_PEER_UIDS: usize = 16;
#[cfg(any(target_os = "linux", target_os = "android"))]
const MAX_SELINUX_CONTEXT_BYTES: usize = 256;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LocalSocketPolicy {
    /// DU startup must not unlink any preexisting endpoint.
    pub du_strict: bool,
    pub socket_group: Option<u32>,
    pub allowed_peer_uids: Vec<u32>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub allowed_peer_selinux_context: Option<String>,
}

impl LocalSocketPolicy {
    fn validate(self) -> io::Result<ValidatedPolicy> {
        let allowed_peer_uids: BTreeSet<u32> = self.allowed_peer_uids.into_iter().collect();
        if allowed_peer_uids.len() > MAX_ALLOWED_PEER_UIDS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "at most {MAX_ALLOWED_PEER_UIDS} allowed management socket UIDs are supported"
                ),
            ));
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let allowed_peer_selinux_context = match self.allowed_peer_selinux_context {
            Some(context) => {
                if !valid_selinux_context(&context) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid management socket SELinux context",
                    ));
                }
                Some(context)
            }
            None => None,
        };
        Ok(ValidatedPolicy {
            du_strict: self.du_strict,
            socket_group: self.socket_group,
            allowed_peer_uids,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            allowed_peer_selinux_context,
        })
    }
}

struct ValidatedPolicy {
    du_strict: bool,
    socket_group: Option<u32>,
    allowed_peer_uids: BTreeSet<u32>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    allowed_peer_selinux_context: Option<String>,
}

pub(super) struct LocalListener {
    listener: UnixListener,
    path: PathBuf,
    device: u64,
    inode: u64,
    allowed_peer_uids: BTreeSet<u32>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    allowed_peer_selinux_context: Option<String>,
}

impl LocalListener {
    pub(super) fn bind(path: &Path, policy: LocalSocketPolicy) -> io::Result<Self> {
        let policy = policy.validate()?;
        let parent = path
            .parent()
            .filter(|path| path.is_absolute())
            .ok_or(io::ErrorKind::InvalidInput)?;
        // SAFETY: These libc calls return the effective IDs of this process.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let expected_gid = policy.socket_group.unwrap_or(gid);
        if policy.du_strict {
            // Native boot substrate must have prepared the exact real parent.
            if parent.canonicalize()? != parent {
                return Err(io::Error::other("DU socket parent must be canonical"));
            }
            #[cfg(target_os = "android")]
            crate::du_runtime::check_socket_label(parent)?;
        }
        match DirBuilder::new().mode(0o750).create(parent) {
            Ok(()) => {
                if fs::symlink_metadata(parent)?.gid() != expected_gid {
                    lchown(parent, None, Some(expected_gid))?;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        let directory = fs::symlink_metadata(parent)?;
        if !directory.is_dir()
            || directory.uid() != uid
            || directory.gid() != expected_gid
            || directory.mode() & 0o027 != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "management socket directory must be owned by the service and matching group with mode 0750 or stricter",
            ));
        }
        match fs::symlink_metadata(path) {
            Ok(_) if policy.du_strict => return Err(io::ErrorKind::AlreadyExists.into()),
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
        let listener = UnixListener::bind(path)?;
        let metadata = fs::symlink_metadata(path)?;
        let active = Self {
            listener,
            path: path.to_owned(),
            device: metadata.dev(),
            inode: metadata.ino(),
            allowed_peer_uids: policy.allowed_peer_uids,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            allowed_peer_selinux_context: policy.allowed_peer_selinux_context,
        };
        // Restrict the newly created socket before granting group access.
        fs::set_permissions(path, Permissions::from_mode(0o600))?;
        if metadata.gid() != expected_gid {
            lchown(path, None, Some(expected_gid))?;
        }
        #[cfg(target_os = "android")]
        if policy.du_strict {
            crate::du_runtime::label_socket(path)?;
        }
        fs::set_permissions(path, Permissions::from_mode(0o660))?;
        if policy.du_strict {
            let observed = fs::symlink_metadata(path)?;
            if !observed.file_type().is_socket()
                || observed.dev() != active.device
                || observed.ino() != active.inode
                || observed.uid() != uid
                || observed.gid() != expected_gid
                || observed.mode() & 0o777 != 0o660
            {
                return Err(io::Error::other("DU app socket changed during publication"));
            }
        }
        Ok(active)
    }

    pub(super) async fn accept(&self) -> UnixStream {
        loop {
            match self.listener.accept().await {
                Ok((stream, _)) => {
                    if let Err(error) = self.authorize_peer(&stream) {
                        eprintln!("rusttier-one management socket rejected peer: {error}");
                        continue;
                    }
                    return stream;
                }
                Err(error) => {
                    eprintln!("rusttier-one management socket accept: {error}");
                    tokio::time::sleep(super::LISTENER_RETRY_DELAY).await;
                }
            }
        }
    }

    fn authorize_peer(&self, stream: &UnixStream) -> io::Result<()> {
        if !self.allowed_peer_uids.is_empty() {
            let uid = peer_uid(stream)?;
            if !self.allowed_peer_uids.contains(&uid) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("peer UID {uid} is not in the allowlist"),
                ));
            }
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if self.allowed_peer_selinux_context.is_some() {
            check_peer_selinux_result(
                peer_selinux_context(stream),
                self.allowed_peer_selinux_context.as_deref(),
            )?;
        }
        Ok(())
    }
}

impl Drop for LocalListener {
    fn drop(&mut self) {
        if let Ok(metadata) = fs::symlink_metadata(&self.path)
            && metadata.file_type().is_socket()
            && metadata.dev() == self.device
            && metadata.ino() == self.inode
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    #[repr(C)]
    struct PeerCred {
        pid: libc::pid_t,
        uid: libc::uid_t,
        gid: libc::gid_t,
    }
    let mut credentials = PeerCred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut size = std::mem::size_of::<PeerCred>() as libc::socklen_t;
    // SAFETY: Both pointers refer to initialized objects of the advertised size
    // and the stream owns a live descriptor.
    let code = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut PeerCred).cast(),
            &mut size,
        )
    };
    if code != 0 {
        return Err(io::Error::last_os_error());
    }
    if size as usize != std::mem::size_of::<PeerCred>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected peer credentials length",
        ));
    }
    Ok(credentials.uid)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let mut euid: libc::uid_t = 0;
    let mut egid: libc::gid_t = 0;
    // SAFETY: Both output pointers refer to initialized storage and the stream
    // owns a live descriptor.
    let code = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut euid, &mut egid) };
    if code != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(euid)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn valid_selinux_context(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_SELINUX_CONTEXT_BYTES
        && text.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'_' | b'-' | b'.' | b',')
        })
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn parse_peer_selinux_bytes(bytes: &[u8]) -> io::Result<&str> {
    let raw = bytes.strip_suffix(&[0]).unwrap_or(bytes);
    if raw.is_empty() || raw.len() > MAX_SELINUX_CONTEXT_BYTES || raw.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unexpected peer SELinux context",
        ));
    }
    let text = std::str::from_utf8(raw).map_err(|_| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "peer SELinux context is not valid UTF-8",
        )
    })?;
    if !valid_selinux_context(text) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "peer SELinux context contains invalid characters",
        ));
    }
    Ok(text)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn check_peer_selinux_result(
    observed: io::Result<String>,
    required: Option<&str>,
) -> io::Result<()> {
    let Some(expected) = required else {
        return Ok(());
    };
    let actual = observed.map_err(|error| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("peer SELinux context unavailable: {error}"),
        )
    })?;
    if actual != expected {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "peer SELinux context does not match policy",
        ));
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn peer_selinux_context(stream: &UnixStream) -> io::Result<String> {
    let mut buffer = [0u8; MAX_SELINUX_CONTEXT_BYTES + 1];
    let mut size = buffer.len() as libc::socklen_t;
    // SAFETY: Buffer and size refer to initialized stack objects matching the
    // length advertised to getsockopt on a live descriptor.
    let code = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERSEC,
            buffer.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if code != 0 {
        return Err(io::Error::last_os_error());
    }
    if size == 0 || size as usize > buffer.len() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unexpected peer SELinux context length",
        ));
    }
    Ok(parse_peer_selinux_bytes(&buffer[..size as usize])?.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn binds_connects_and_cleans_up_socket_without_touching_replaced_path() {
        let root = tempfile::tempdir().unwrap();
        let socket_path = root.path().join("sockdir/rusttier.sock");
        let listener = LocalListener::bind(&socket_path, LocalSocketPolicy::default()).unwrap();
        let mut client = UnixStream::connect(&socket_path).await.unwrap();
        let mut server = listener.accept().await;
        client.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        drop(listener);
        assert!(!socket_path.exists());

        // Reject regular files and symlinks at the socket path.
        fs::write(&socket_path, b"not a socket").unwrap();
        assert_eq!(
            LocalListener::bind(&socket_path, LocalSocketPolicy::default())
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        fs::remove_file(&socket_path).unwrap();
        std::os::unix::fs::symlink(root.path().join("missing"), &socket_path).unwrap();
        assert_eq!(
            LocalListener::bind(&socket_path, LocalSocketPolicy::default())
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        fs::remove_file(&socket_path).unwrap();

        // Replacing the pathname preserves the replacement on drop.
        let listener = LocalListener::bind(&socket_path, LocalSocketPolicy::default()).unwrap();
        fs::remove_file(&socket_path).unwrap();
        fs::write(&socket_path, b"replacement").unwrap();
        drop(listener);
        assert_eq!(fs::read(&socket_path).unwrap(), b"replacement");
    }

    #[tokio::test]
    async fn du_strict_refuses_stale_socket_without_unlink() {
        let root = tempfile::tempdir().unwrap();
        let parent = root.path().canonicalize().unwrap().join("sockdir");
        DirBuilder::new().mode(0o750).create(&parent).unwrap();
        let p = parent.join("rusttier.sock");
        let listener = std::os::unix::net::UnixListener::bind(&p).unwrap();
        drop(listener);
        let old = fs::symlink_metadata(&p).unwrap();
        let result = LocalListener::bind(
            &p,
            LocalSocketPolicy {
                du_strict: true,
                ..Default::default()
            },
        );
        assert!(result.is_err());
        assert_eq!(fs::symlink_metadata(&p).unwrap().ino(), old.ino());
    }

    #[tokio::test]
    async fn enforces_allowed_peer_uid_and_keeps_accepting_authorized_clients() {
        let root = tempfile::tempdir().unwrap();
        let socket_path = root.path().join("sockdir/rusttier.sock");
        // SAFETY: geteuid returns the process effective UID.
        let my_uid = unsafe { libc::geteuid() };
        let disallowed_uid = my_uid.wrapping_add(1);

        let deny_listener = LocalListener::bind(
            &socket_path,
            LocalSocketPolicy {
                allowed_peer_uids: vec![disallowed_uid],
                ..LocalSocketPolicy::default()
            },
        )
        .unwrap();
        let mut denied = UnixStream::connect(&socket_path).await.unwrap();
        let accept_task = tokio::spawn(async move { deny_listener.accept().await });
        let mut buf = [0u8; 1];
        assert_eq!(denied.read(&mut buf).await.unwrap(), 0);
        accept_task.abort();
        let _ = accept_task.await;

        let allow_listener = LocalListener::bind(
            &socket_path,
            LocalSocketPolicy {
                allowed_peer_uids: vec![disallowed_uid, my_uid],
                ..LocalSocketPolicy::default()
            },
        )
        .unwrap();
        let mut allowed = UnixStream::connect(&socket_path).await.unwrap();
        let mut server = allow_listener.accept().await;
        allowed.write_all(b"ok").await.unwrap();
        let mut out = [0u8; 2];
        server.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"ok");
    }

    #[test]
    fn rejects_more_than_max_allowed_peer_uids() {
        let root = tempfile::tempdir().unwrap();
        let socket_path = root.path().join("sockdir/rusttier.sock");
        let policy = LocalSocketPolicy {
            allowed_peer_uids: (0..=(MAX_ALLOWED_PEER_UIDS as u32)).collect(),
            ..LocalSocketPolicy::default()
        };
        assert_eq!(
            LocalListener::bind(&socket_path, policy)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn validates_and_compares_selinux_contexts() {
        let ctx = "u:r:untrusted_app:s0:c100,c256";
        assert!(valid_selinux_context(ctx));
        assert!(!valid_selinux_context(""));
        assert!(!valid_selinux_context("u:r:app s0"));
        assert!(!valid_selinux_context("u:r:app\0:s0"));
        assert_eq!(
            parse_peer_selinux_bytes(b"u:r:untrusted_app:s0:c100,c256\0").unwrap(),
            ctx
        );
        assert!(parse_peer_selinux_bytes(b"u:r:app\0extra\0").is_err());
        assert!(check_peer_selinux_result(Ok(ctx.into()), Some(ctx)).is_ok());
        assert!(check_peer_selinux_result(Ok("u:r:other:s0".into()), Some(ctx)).is_err());
        assert!(
            check_peer_selinux_result(
                Err(io::Error::from_raw_os_error(libc::ENOPROTOOPT)),
                Some(ctx)
            )
            .is_err()
        );
        assert!(
            LocalSocketPolicy {
                allowed_peer_selinux_context: Some("bad context".into()),
                ..LocalSocketPolicy::default()
            }
            .validate()
            .is_err()
        );
    }
}
