//! Publish daemon discovery files and maintain node state across process sessions.

use std::fs;
use std::io;
use std::path::Path;
use std::time::{Duration, SystemTime};

use rusttier::{DirectoryStateStore, Error as NodeError, RuntimeError, StateKey, StateStore};
use tokio::sync::oneshot;
use tokio::time::{Instant, MissedTickBehavior, interval_at};

use crate::credentials::{write_discovery, write_private};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux::stock_process;
#[cfg(target_os = "linux")]
pub use linux::{Startup, close_inherited_descriptors, detach, ignore_diagnostic_signals};
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::Startup;
#[cfg(target_os = "macos")]
use macos::stock_process;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::stock_process;
#[cfg(windows)]
pub use windows::{Startup, run_console, start_service};

const PID_FILE: &str = "zerotier-one.pid";
const PORT_FILE: &str = "zerotier-one.port";
const PEER_CACHE_MAX_AGE: Duration = Duration::from_secs(30 * 24 * 60 * 60);
const PEER_CACHE_SCAN_INTERVAL: Duration = Duration::from_secs(60 * 60);
pub const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

pub fn startup_cancelled() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "startup cancelled")
}

pub async fn prune_old_peers(cache: &DirectoryStateStore) {
    let Some(cutoff) = SystemTime::now().checked_sub(PEER_CACHE_MAX_AGE) else {
        return;
    };
    let result = async {
        let cache = cache.try_clone()?;
        tokio::task::spawn_blocking(move || cache.prune_peer_cache(cutoff))
            .await
            .map_err(io::Error::other)?
    }
    .await;
    if let Err(error) = result {
        eprintln!("rusttier-one could not prune the peer cache: {error}");
    }
}

pub async fn maintain_peer_cache(cache: DirectoryStateStore, mut stop: oneshot::Receiver<()>) {
    let mut scan = interval_at(
        Instant::now() + PEER_CACHE_SCAN_INTERVAL,
        PEER_CACHE_SCAN_INTERVAL,
    );
    scan.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = &mut stop => return,
            _ = scan.tick() => prune_old_peers(&cache).await,
        }
    }
}

pub fn is_identity_collision(error: &(dyn std::error::Error + 'static)) -> bool {
    matches!(
        error.downcast_ref::<RuntimeError>(),
        Some(RuntimeError::Node(NodeError::IdentityCollision))
    )
}

pub fn backup_colliding_identity(home: &Path, store: &mut impl StateStore) -> io::Result<()> {
    let secret = store
        .load(StateKey::IdentitySecret)?
        .filter(|secret| !secret.is_empty())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "colliding identity is missing"))?;
    write_private(&home.join("identity.secret.saved_after_collision"), &secret)?;
    // The secret decides the next node's identity. Delete it last, after the
    // backup is durable and the retired public identity has been removed.
    store.save(StateKey::IdentityPublic, None)?;
    store.save(StateKey::IdentitySecret, None)
}

pub struct RuntimeFiles<'a>(Option<&'a Path>);

impl<'a> RuntimeFiles<'a> {
    pub fn claim(home: &'a Path) -> io::Result<Self> {
        let owner = match stock_process(home)? {
            DiscoveryOwner::Stale => None,
            #[cfg(unix)]
            DiscoveryOwner::Active(pid) => Some(format!(
                "ZeroTier One process {pid} is using {}",
                home.display()
            )),
            DiscoveryOwner::Unknown(pid) => Some(format!(
                "cannot verify state directory ownership for live process {pid}; preserved discovery files in {}",
                home.display()
            )),
        };
        if let Some(owner) = owner {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, owner));
        }
        remove_discovery_files(home)?;
        Ok(Self(Some(home)))
    }

    pub fn publish(&self, port: u16) -> io::Result<()> {
        let home = self.0.expect("claimed runtime directory");
        write_discovery(
            &home.join(PID_FILE),
            std::process::id().to_string().as_bytes(),
        )?;
        write_discovery(&home.join(PORT_FILE), port.to_string().as_bytes())
    }

    pub fn remove(mut self) -> io::Result<()> {
        self.0.take().map_or(Ok(()), remove_discovery_files)
    }
}

impl Drop for RuntimeFiles<'_> {
    fn drop(&mut self) {
        if let Some(home) = self.0 {
            let _ = remove_discovery_files(home);
        }
    }
}

fn remove_discovery_files(home: &Path) -> io::Result<()> {
    let port = remove_if_exists(&home.join(PORT_FILE));
    let pid = remove_if_exists(&home.join(PID_FILE));
    port.and(pid)
}

fn remove_if_exists(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

enum DiscoveryOwner {
    Stale,
    #[cfg(unix)]
    Active(u32),
    Unknown(u32),
}

pub(crate) fn migration_source_in_use(home: &Path) -> io::Result<bool> {
    Ok(!matches!(stock_process(home)?, DiscoveryOwner::Stale))
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    use rusttier::{DirectoryStateStore, Node, NodeOptions};

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn peer_cache_maintenance_repeats_each_hour() {
        let home = tempfile::tempdir().unwrap();
        let mut store = DirectoryStateStore::open(home.path()).unwrap();
        let key = StateKey::Peer(0x123456789a);
        let path = home.path().join("peers.d/123456789a.peer");
        let (stop, shutdown) = oneshot::channel();
        let task = tokio::spawn(maintain_peer_cache(store.try_clone().unwrap(), shutdown));
        tokio::task::yield_now().await;

        for _ in 0..2 {
            store.save(key, Some(b"expired peer")).unwrap();
            fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(SystemTime::now() - PEER_CACHE_MAX_AGE - Duration::from_secs(60))
                .unwrap();
            tokio::time::advance(PEER_CACHE_SCAN_INTERVAL - Duration::from_secs(2)).await;
            assert!(path.is_file());
            tokio::time::advance(Duration::from_secs(2)).await;
            tokio::time::timeout(Duration::from_secs(1), async {
                while path.exists() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
        }

        stop.send(()).unwrap();
        task.await.unwrap();
    }

    #[test]
    fn collision_rotation_preserves_the_old_secret_and_membership() {
        let home = tempfile::tempdir().unwrap();
        let mut store = DirectoryStateStore::open(home.path()).unwrap();
        let old = Node::new(store.try_clone().unwrap(), NodeOptions::default(), 1000).unwrap();
        let old_id = old.id();
        drop(old);
        let secret = store.load(StateKey::IdentitySecret).unwrap().unwrap();
        let public = store.load(StateKey::IdentityPublic).unwrap().unwrap();
        let membership = StateKey::Network(0x123456789a000001);
        store.save(membership, Some(b"cached config")).unwrap();
        let backup = home.path().join("identity.secret.saved_after_collision");

        fs::create_dir(&backup).unwrap();
        assert!(backup_colliding_identity(home.path(), &mut store).is_err());
        assert_eq!(
            store.load(StateKey::IdentitySecret).unwrap(),
            Some(secret.clone())
        );
        assert_eq!(store.load(StateKey::IdentityPublic).unwrap(), Some(public));
        fs::remove_dir(&backup).unwrap();

        backup_colliding_identity(home.path(), &mut store).unwrap();
        assert_eq!(fs::read(&backup).unwrap(), secret);
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(&backup).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(store.load(StateKey::IdentitySecret).unwrap().is_none());
        assert!(store.load(StateKey::IdentityPublic).unwrap().is_none());
        assert!(DirectoryStateStore::open(home.path()).is_err());
        let new = Node::new(store.try_clone().unwrap(), NodeOptions::default(), 2000).unwrap();
        assert_ne!(new.id(), old_id);
        assert_eq!(store.load(membership).unwrap().unwrap(), b"cached config");
        assert_eq!(fs::read(&backup).unwrap(), secret);
    }
}
