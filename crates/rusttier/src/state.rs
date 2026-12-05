//! Define persistent node state and its lock-protected, atomic directory implementation.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::SystemTime;

use rusttier_sys as ffi;

pub(crate) mod directory_watch;
use directory_watch::{StateDirectoryWatch, is_state_alias};

#[cfg(unix)]
#[path = "state/unix.rs"]
mod platform;
#[cfg(windows)]
#[path = "state/windows.rs"]
mod platform;
use platform::{
    DirectoryVersion, create_directory, directory_version, open_lock, open_state,
    restrict_identity, same_record, sync_directory, temporary_state,
};

/// File operations shared by the state store and the RustTier executables.
#[doc(hidden)]
pub mod files {
    use std::fs::File;
    use std::io::{self, Write};
    use std::path::Path;

    pub use super::platform::FileVersion;

    /// Open a state file for reading without following its final link.
    /// Enable `restrict` if the caller will tighten the open file's permissions.
    pub fn open_nofollow(path: &Path, restrict: bool) -> io::Result<File> {
        super::platform::open_nofollow(path, restrict)
    }

    /// Stage and flush data in a temporary file with private permissions.
    pub fn stage_private(directory: &Path, data: &[u8]) -> io::Result<tempfile::NamedTempFile> {
        let mut file = super::temporary_state(directory, true)?;
        file.write_all(data)?;
        file.as_file().sync_all()?;
        Ok(file)
    }

    /// Flush a directory entry after publication where the platform permits it.
    pub fn sync_directory(directory: &Path) -> io::Result<()> {
        super::sync_directory(directory)
    }

    /// Create a private state directory and any missing parents.
    pub fn ensure_directory(directory: &Path) -> io::Result<()> {
        super::create_private_directory(directory)
    }

    /// Restrict an open secret file to the owner using the platform's permissions.
    pub fn restrict_private(file: &File) -> io::Result<()> {
        super::restrict_identity(file, &file.metadata()?)
    }

    /// Permit elevated local administrators to read service discovery or credentials.
    #[cfg(windows)]
    pub fn restrict_management(file: &File) -> io::Result<()> {
        super::platform::restrict_management(file)
    }

    /// Permit authenticated users to read the service address without granting credential access.
    #[cfg(windows)]
    pub fn restrict_discovery(file: &File) -> io::Result<()> {
        super::platform::restrict_discovery(file)
    }

    /// Check whether two paths name the same directory entry without following links.
    pub fn same_record(canonical: &Path, alternate: &Path) -> io::Result<bool> {
        super::same_record(canonical, alternate)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::fs;

        #[test]
        fn distinguishes_replacements_from_an_unchanged_file() {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("config");
            assert!(FileVersion::read(directory.path()).unwrap().is_some());
            assert!(FileVersion::read(&path).unwrap().is_none());
            fs::write(&path, b"old").unwrap();
            let version = FileVersion::read(&path).unwrap();
            assert!(version == FileVersion::read(&path).unwrap());
            stage_private(directory.path(), b"new")
                .unwrap()
                .persist(&path)
                .unwrap();
            assert!(version != FileVersion::read(&path).unwrap());
        }
    }
}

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
    version: DirectoryVersion,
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
        let (lock, created) = match open_lock(&lock_path, true) {
            Ok(lock) => (lock, true),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                (open_lock(&lock_path, false)?, false)
            }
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
            sync_directory(&directory)?;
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
            let mut file = temporary_state(parent, key == StateKey::IdentitySecret)?;
            file.write_all(value)?;
            if durable {
                file.as_file().sync_all()?;
            }
            let alias: Option<PathBuf> = match file.persist(&path) {
                Ok(_) => None,
                #[cfg(target_vendor = "apple")]
                Err(error)
                    if error.error.kind() == io::ErrorKind::AlreadyExists
                        && matches!(key, StateKey::Network(_) | StateKey::Moon(_)) =>
                {
                    Some(self.publish_case_alias(key, &path, error)?)
                }
                Err(error) => return Err(error.into()),
            };
            if durable {
                sync_directory(parent)?;
            }
            // Retire the old name after publishing its replacement.
            if self.remove_alternates(key, &path, Some(alias.as_deref().unwrap_or(&path)))?
                && durable
            {
                sync_directory(parent)?;
            }
        } else {
            // Delete the fallback first so a failed deletion cannot expose stale state.
            let removed_alternates = self.remove_alternates(key, &path, None)?;
            if (remove_if_exists(&path)? || removed_alternates) && durable {
                sync_directory(parent)?;
            }
        }
        Ok(())
    }

    #[cfg(target_vendor = "apple")]
    fn publish_case_alias(
        &self,
        key: StateKey,
        canonical: &Path,
        error: tempfile::PersistError,
    ) -> io::Result<PathBuf> {
        // A case-folded alias can block rename to the requested spelling.
        // Only retry if the directory contains one legacy name and no exact
        // canonical entry. Keep the legacy entry readable until replacement.
        let directory = canonical.parent().expect("state path has a parent");
        for entry in fs::read_dir(directory)? {
            if Some(entry?.file_name().as_os_str()) == canonical.file_name() {
                return Err(error.into());
            }
        }
        let mut aliases = self.alternate_paths(key, canonical, true)?;
        if aliases.len() != 1 {
            return Err(error.into());
        }
        let alias = aliases.pop().expect("one legacy name");
        platform::persist_alias(error.file, &alias)?;
        Ok(alias)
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
        let version = directory_version(&metadata);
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
        keep: Option<&Path>,
    ) -> io::Result<bool> {
        // Deletion must also see newly added aliases on filesystems whose
        // directory timestamps have not advanced since the previous scan.
        let paths = self.alternate_paths(key, canonical, keep.is_none())?;
        if paths.is_empty() {
            return Ok(false);
        }
        let mut removed = false;
        for path in paths {
            // On a case-insensitive filesystem the alternate name may refer
            // to the actual record we just committed.
            if let Some(keep) = keep
                && same_record(keep, &path)?
            {
                continue;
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
    let secret = key == StateKey::IdentitySecret;
    match open_state(path, secret) {
        Ok(file) => {
            let metadata = file.metadata()?;
            if !metadata.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{} is not a regular state file", path.display()),
                ));
            }
            if secret {
                restrict_identity(&file, &metadata)?;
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
    match create_directory(path) {
        Ok(()) => sync_directory(if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        }),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists && path.is_dir() => Ok(()),
        Err(error) => Err(error),
    }
}
