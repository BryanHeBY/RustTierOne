//! Define persistent node state and its lock-protected, atomic directory implementation.

use std::collections::HashMap;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::SystemTime;

use rusttier_sys as ffi;

pub(crate) mod directory_watch;
use directory_watch::{StateDirectoryWatch, is_state_alias};

/// State objects handled by the host, independent of their storage backend.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum StateKey {
    /// The local public identity.
    IdentityPublic,
    /// The local identity including its private key.
    IdentitySecret,
    /// The current signed Planet definition.
    Planet,
    /// A signed Moon definition, keyed by world ID.
    Moon(u64),
    /// Cached path and identity state for a peer node address.
    Peer(u64),
    /// A remembered network configuration, keyed by network ID.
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
    /// Load the bytes of a stored object, returning None for a missing object.
    fn load(&mut self, key: StateKey) -> io::Result<Option<Vec<u8>>>;

    /// Load up to `limit` bytes of an object. Storage backends can override
    /// this to limit reads before allocating memory.
    fn load_prefix(&mut self, key: StateKey, limit: usize) -> io::Result<Option<Vec<u8>>> {
        let mut value = self.load(key)?;
        if let Some(bytes) = &mut value {
            bytes.truncate(limit);
        }
        Ok(value)
    }

    /// Persist a value, or delete the object if `value` is `None`.
    fn save(&mut self, key: StateKey, value: Option<&[u8]>) -> io::Result<()>;

    /// List network IDs the runtime should rejoin at startup.
    fn remembered_networks(&mut self) -> io::Result<Vec<u64>> {
        Ok(Vec::new())
    }

    /// List Moon IDs the runtime should load at startup.
    fn remembered_moons(&mut self) -> io::Result<Vec<u64>> {
        Ok(Vec::new())
    }
}

/// On-disk storage using the ZeroTier One client's state file names.
/// Reading an existing private identity restricts any group or other access to it.
pub struct DirectoryStateStore {
    root: PathBuf,
    _lock: File,
    peer_cache: Arc<Mutex<()>>,
    aliases: Arc<Mutex<HashMap<PathBuf, AliasIndex>>>,
}

struct AliasIndex {
    version: (u64, u64, i64, i64, i64, i64),
    paths: HashMap<String, Vec<PathBuf>>,
    watch: Option<StateDirectoryWatch>,
}

impl DirectoryStateStore {
    /// Open and lock a state directory for one RustTier node.
    pub fn open(root: impl Into<PathBuf>) -> io::Result<Self> {
        Self::open_with_initialization_status(root).map(|(store, _)| store)
    }

    /// Open and lock the state directory and report whether this call made its lock file.
    ///
    /// An existing lock file can survive startup failure. Callers can use its presence
    /// to require explicit initialization when a directory has no identifiable key.
    pub fn open_with_initialization_status(root: impl Into<PathBuf>) -> io::Result<(Self, bool)> {
        let root = root.into();
        create_private_directory(&root)?;
        let lock_path = root.join(".rusttier.lock");
        let options = |new| {
            OpenOptions::new()
                .write(true)
                .create_new(new)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&lock_path)
        };
        let (lock, created) = match options(true) {
            Ok(lock) => (lock, true),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (options(false)?, false),
            Err(error) => return Err(error),
        };
        if !lock.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the node lock must be a regular file",
            ));
        }
        lock.try_lock()?;
        Ok((
            Self {
                root,
                _lock: lock,
                peer_cache: Arc::default(),
                aliases: Arc::default(),
            },
            created,
        ))
    }

    /// Keep exclusive ownership of the state directory after the store is dropped.
    pub fn retain_lock(&self) -> io::Result<impl Send + Sync + use<>> {
        self._lock.try_clone()
    }

    /// Reuse the locked directory across consecutive node runtimes. The
    /// directory remains locked until the last store or retained lock drops.
    /// Use the stores with only one live node at a time.
    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            root: self.root.clone(),
            _lock: self._lock.try_clone()?,
            peer_cache: Arc::clone(&self.peer_cache),
            aliases: Arc::clone(&self.aliases),
        })
    }

    /// Remove regular files in `peers.d` in either supported cache format whose
    /// modification times are strictly before the cutoff. Cloned stores
    /// serialize this scan with peer loads and saves.
    pub fn prune_peer_cache(&self, older_than: SystemTime) -> io::Result<usize> {
        let _peers = self.lock_peer_cache()?;
        let directory = self.root.join("peers.d");
        match fs::symlink_metadata(&directory) {
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => return Ok(0),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(0),
            Err(error) => return Err(error),
        }
        let mut removed = 0;
        for entry in fs::read_dir(&directory)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let id = name.strip_suffix(".peer").unwrap_or(name);
            if id.len() != 10 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                continue;
            }
            let metadata = match entry.metadata() {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            if metadata.is_file()
                && metadata.modified()? < older_than
                && remove_if_exists(&entry.path())?
            {
                removed += 1;
            }
        }
        if removed != 0 {
            File::open(directory)?.sync_all()?;
        }
        Ok(removed)
    }

    /// Publish a batch of disposable peer cache entries with atomic file replacement.
    ///
    /// This best-effort cache operation skips filesystem durability barriers.
    /// A missing or corrupt cache entry can be rediscovered by the core.
    pub fn save_peer_cache_batch<'a>(
        &self,
        entries: impl IntoIterator<Item = (u64, Option<&'a [u8]>)>,
    ) -> io::Result<()> {
        let _peers = self.lock_peer_cache()?;
        let mut failure = None;
        for (peer, value) in entries {
            if let Err(error) = self.save_value(StateKey::Peer(peer), value, false) {
                failure.get_or_insert_with(|| {
                    io::Error::new(error.kind(), format!("peer {peer:010x}: {error}"))
                });
            }
        }
        failure.map_or(Ok(()), Err)
    }

    fn save_value(&self, key: StateKey, value: Option<&[u8]>, durable: bool) -> io::Result<()> {
        let path = self.path(key);
        let parent = path.parent().expect("state paths always have a parent");
        if let Some(value) = value {
            create_private_directory(parent)?;
            let mut file = tempfile::Builder::new()
                .prefix(".rusttier-")
                .tempfile_in(parent)?;
            file.write_all(value)?;
            if durable {
                file.as_file().sync_all()?;
            }
            file.persist(&path)?;
            if durable {
                File::open(parent)?.sync_all()?;
            }
            // Retire the old name after publishing its replacement.
            if self.remove_alternates(key, &path, true)? && durable {
                File::open(parent)?.sync_all()?;
            }
        } else {
            // Delete the fallback first so a failed deletion cannot expose stale state.
            let removed_alternates = self.remove_alternates(key, &path, false)?;
            if (remove_if_exists(&path)? || removed_alternates) && durable {
                File::open(parent)?.sync_all()?;
            }
        }
        Ok(())
    }

    fn lock_peer_cache(&self) -> io::Result<MutexGuard<'_, ()>> {
        self.peer_cache
            .lock()
            .map_err(|_| io::Error::other("peer cache lock poisoned"))
    }

    fn path(&self, key: StateKey) -> PathBuf {
        match key {
            StateKey::IdentityPublic => self.root.join("identity.public"),
            StateKey::IdentitySecret => self.root.join("identity.secret"),
            StateKey::Planet => self.root.join("planet"),
            StateKey::Moon(id) => self.root.join("moons.d").join(format!("{id:016x}.moon")),
            StateKey::Peer(id) => self.root.join("peers.d").join(format!("{id:010x}.peer")),
            StateKey::Network(id) => self.root.join("networks.d").join(format!("{id:016x}.conf")),
        }
    }

    fn alternate_paths(
        &self,
        key: StateKey,
        canonical: &Path,
        refresh: bool,
    ) -> io::Result<Vec<PathBuf>> {
        match key {
            StateKey::Peer(id) => Ok(vec![self.root.join("peers.d").join(format!("{id:010x}"))]),
            StateKey::Network(_) => self.case_aliases(canonical, ".conf", refresh),
            StateKey::Moon(_) => self.case_aliases(canonical, ".moon", refresh),
            _ => Ok(Vec::new()),
        }
    }

    fn case_aliases(
        &self,
        canonical: &Path,
        suffix: &str,
        refresh: bool,
    ) -> io::Result<Vec<PathBuf>> {
        let directory = canonical.parent().expect("state path has a parent");
        let mut aliases = self
            .aliases
            .lock()
            .map_err(|_| io::Error::other("state alias index lock poisoned"))?;
        let metadata = match fs::metadata(directory) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                aliases.remove(directory);
                return Ok(Vec::new());
            }
            Err(error) => return Err(error),
        };
        let version = (
            metadata.dev(),
            metadata.ino(),
            metadata.mtime(),
            metadata.mtime_nsec(),
            metadata.ctime(),
            metadata.ctime_nsec(),
        );
        let changed = aliases.get_mut(directory).is_none_or(|index| {
            if let Some(watch) = &mut index.watch {
                !watch.watches(directory)
                    || watch
                        .changed(|name| is_state_alias(name, suffix.as_bytes()))
                        .unwrap_or(true)
            } else {
                index.version != version
            }
        });
        if refresh || changed {
            let watch = StateDirectoryWatch::new(directory).ok();
            let mut paths = HashMap::<String, Vec<PathBuf>>::new();
            for entry in fs::read_dir(directory)? {
                let entry = entry?;
                let filename = entry.file_name();
                if let Some(name) = filename.to_str()
                    && is_state_alias(name.as_bytes(), suffix.as_bytes())
                {
                    let kind = entry.file_type()?;
                    if kind.is_file() || kind.is_symlink() {
                        paths
                            .entry(name.to_ascii_lowercase())
                            .or_default()
                            .push(entry.path());
                    }
                }
            }
            for paths in paths.values_mut() {
                paths.sort_unstable();
            }
            aliases.insert(
                directory.to_owned(),
                AliasIndex {
                    version,
                    paths,
                    watch,
                },
            );
        }
        let name = canonical
            .file_name()
            .and_then(|name| name.to_str())
            .expect("ASCII state file name");
        Ok(aliases[directory]
            .paths
            .get(name)
            .cloned()
            .unwrap_or_default())
    }

    fn remove_alternates(
        &self,
        key: StateKey,
        canonical: &Path,
        keep_canonical: bool,
    ) -> io::Result<bool> {
        // Deletion must also see newly added aliases on filesystems whose
        // directory timestamps have not advanced since the previous scan.
        let paths = self.alternate_paths(key, canonical, !keep_canonical)?;
        if paths.is_empty() {
            return Ok(false);
        }
        let kept = keep_canonical
            .then(|| fs::symlink_metadata(canonical))
            .transpose()?;
        let mut removed = false;
        for path in paths {
            if let Some(kept) = &kept {
                match fs::symlink_metadata(&path) {
                    // On a case-insensitive filesystem the alternate name can
                    // refer to the actual record we just committed.
                    Ok(metadata)
                        if metadata.dev() == kept.dev() && metadata.ino() == kept.ino() =>
                    {
                        continue;
                    }
                    Ok(_) => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                    Err(error) => return Err(error),
                }
            }
            removed |= remove_if_exists(&path)?;
        }
        Ok(removed)
    }
}

impl StateStore for DirectoryStateStore {
    fn load(&mut self, key: StateKey) -> io::Result<Option<Vec<u8>>> {
        self.load_prefix(key, usize::MAX)
    }

    fn load_prefix(&mut self, key: StateKey, limit: usize) -> io::Result<Option<Vec<u8>>> {
        // Cache file replacements are atomic, so reads can proceed during a batch.
        let canonical = self.path(key);
        if let Some(value) = read_prefix(&canonical, key, limit)? {
            return Ok(Some(value));
        }
        for path in self.alternate_paths(key, &canonical, false)? {
            if matches!(key, StateKey::Network(_) | StateKey::Moon(_)) && !path.is_file() {
                continue;
            }
            if let Some(value) = read_prefix(&path, key, limit)? {
                return Ok(Some(value));
            }
        }
        Ok(None)
    }

    fn save(&mut self, key: StateKey, value: Option<&[u8]>) -> io::Result<()> {
        let _peers = matches!(key, StateKey::Peer(_))
            .then(|| self.lock_peer_cache())
            .transpose()?;
        self.save_value(key, value, true)
    }

    fn remembered_networks(&mut self) -> io::Result<Vec<u64>> {
        saved_ids(&self.root.join("networks.d"), ".conf")
    }

    fn remembered_moons(&mut self) -> io::Result<Vec<u64>> {
        saved_ids(&self.root.join("moons.d"), ".moon")
    }
}

fn read_prefix(path: &Path, key: StateKey, limit: usize) -> io::Result<Option<Vec<u8>>> {
    match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => {
            let metadata = file.metadata()?;
            if !metadata.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{} is not a regular state file", path.display()),
                ));
            }
            if key == StateKey::IdentitySecret && metadata.mode() & 0o077 != 0 {
                file.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
            let mut value = Vec::new();
            file.take(limit as u64).read_to_end(&mut value)?;
            Ok(Some(value))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn remove_if_exists(path: &Path) -> io::Result<bool> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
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
            && entry.path().is_file()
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
    if path.as_os_str().is_empty() || path.is_dir() {
        return Ok(());
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    create_private_directory(parent)?;
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => File::open(if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        })?
        .sync_all(),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists && path.is_dir() => Ok(()),
        Err(error) => Err(error),
    }
}
