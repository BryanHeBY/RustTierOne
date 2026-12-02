use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use rusttier_sys as ffi;

/// State objects handled by the host, independent of their storage backend.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum StateKey {
    IdentityPublic,
    IdentitySecret,
    Planet,
    Moon(u64),
    Peer(u64),
    Network(u64),
}

impl StateKey {
    pub(crate) fn from_native(kind: ffi::ZT_StateObjectType, id: u64) -> Option<Self> {
        match kind {
            ffi::ZT_STATE_OBJECT_IDENTITY_PUBLIC => Some(Self::IdentityPublic),
            ffi::ZT_STATE_OBJECT_IDENTITY_SECRET => Some(Self::IdentitySecret),
            ffi::ZT_STATE_OBJECT_PLANET => Some(Self::Planet),
            ffi::ZT_STATE_OBJECT_MOON => Some(Self::Moon(id)),
            ffi::ZT_STATE_OBJECT_PEER => Some(Self::Peer(id)),
            ffi::ZT_STATE_OBJECT_NETWORK_CONFIG => Some(Self::Network(id)),
            _ => None,
        }
    }
}

/// Synchronous state storage used from native callbacks on the node's owner
/// thread. Values are opaque to the host. Implementations storing
/// [`StateKey::IdentitySecret`] must restrict access to it.
pub trait StateStore {
    fn load(&mut self, key: StateKey) -> io::Result<Option<Vec<u8>>>;

    /// Persist a value, or delete the object if `value` is `None`.
    fn save(&mut self, key: StateKey, value: Option<&[u8]>) -> io::Result<()>;

    fn remembered_networks(&mut self) -> io::Result<Vec<u64>> {
        Ok(Vec::new())
    }

    fn remembered_moons(&mut self) -> io::Result<Vec<u64>> {
        Ok(Vec::new())
    }
}

/// On-disk storage using the ZeroTier One client's state file names.
pub struct DirectoryStateStore {
    root: PathBuf,
    _lock: File,
}

impl DirectoryStateStore {
    /// Open and lock a state directory for one RustTier node.
    pub fn open(root: impl Into<PathBuf>) -> io::Result<Self> {
        let root = root.into();
        create_private_directory(&root)?;
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(root.join(".rusttier.lock"))?;
        lock.try_lock()?;
        Ok(Self { root, _lock: lock })
    }

    fn path(&self, key: StateKey) -> PathBuf {
        match key {
            StateKey::IdentityPublic => self.root.join("identity.public"),
            StateKey::IdentitySecret => self.root.join("identity.secret"),
            StateKey::Planet => self.root.join("planet"),
            StateKey::Moon(id) => self.root.join("moons.d").join(format!("{id:016x}.moon")),
            StateKey::Peer(id) => self.root.join("peers.d").join(format!("{id:010x}")),
            StateKey::Network(id) => self.root.join("networks.d").join(format!("{id:016x}.conf")),
        }
    }
}

impl StateStore for DirectoryStateStore {
    fn load(&mut self, key: StateKey) -> io::Result<Option<Vec<u8>>> {
        match fs::read(self.path(key)) {
            Ok(value) => Ok(Some(value)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn save(&mut self, key: StateKey, value: Option<&[u8]>) -> io::Result<()> {
        let path = self.path(key);
        let parent = path.parent().expect("state paths always have a parent");
        if let Some(value) = value {
            create_private_directory(parent)?;
            let mut file = tempfile::Builder::new()
                .prefix(".rusttier-")
                .tempfile_in(parent)?;
            file.write_all(value)?;
            file.as_file().sync_all()?;
            file.persist(&path)?;
        } else if let Err(error) = fs::remove_file(path.as_path()) {
            return match error.kind() {
                io::ErrorKind::NotFound => Ok(()),
                _ => Err(error),
            };
        }
        File::open(parent)?.sync_all()
    }

    fn remembered_networks(&mut self) -> io::Result<Vec<u64>> {
        saved_ids(&self.root.join("networks.d"), ".conf")
    }

    fn remembered_moons(&mut self) -> io::Result<Vec<u64>> {
        saved_ids(&self.root.join("moons.d"), ".moon")
    }
}

fn saved_ids(directory: &Path, suffix: &str) -> io::Result<Vec<u64>> {
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut ids = Vec::new();
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        if let Some(stem) = name.to_str().and_then(|name| name.strip_suffix(suffix))
            && stem.len() == 16
            && stem.bytes().all(|byte| byte.is_ascii_hexdigit())
            && entry.file_type()?.is_file()
            && let Ok(id) = u64::from_str_radix(stem, 16)
        {
            ids.push(id);
        }
    }
    ids.sort_unstable();
    ids.dedup();
    Ok(ids)
}

fn create_private_directory(path: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(path)
}
