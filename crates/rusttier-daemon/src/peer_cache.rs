//! Coalesce disposable peer cache updates away from the native node thread.

use std::collections::HashMap;
use std::io;
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Arc, Mutex};
use std::thread;

use rusttier::DirectoryStateStore;

const PENDING_LIMIT: usize = 256;
type Update = Arc<Option<Vec<u8>>>;
type Pending = Arc<Mutex<HashMap<u64, Update>>>;

#[derive(Clone)]
pub(super) struct PeerWrites {
    pending: Pending,
    wake: SyncSender<()>,
}

impl PeerWrites {
    pub(super) fn start(disk: DirectoryStateStore) -> io::Result<Self> {
        let pending = Pending::default();
        let updates = pending.clone();
        let (wake, receiver) = sync_channel(1);
        thread::Builder::new()
            .name("rusttier-peer-cache".into())
            .spawn(move || {
                while receiver.recv().is_ok() {
                    let batch = updates.lock().unwrap().clone();
                    if let Err(error) = disk.save_peer_cache_batch(
                        batch
                            .iter()
                            .map(|(&peer, update)| (peer, update.as_deref())),
                    ) {
                        eprintln!("rusttier-one could not write peer cache batch: {error}");
                    }
                    // Keep a replacement queued if it arrived during this write.
                    updates.lock().unwrap().retain(|peer, current| {
                        batch
                            .get(peer)
                            .is_none_or(|written| !Arc::ptr_eq(written, current))
                    });
                }
            })?;
        Ok(Self { pending, wake })
    }

    pub(super) fn save(&self, peer: u64, bytes: Option<&[u8]>) {
        let mut pending = self.pending.lock().unwrap();
        if pending.len() < PENDING_LIMIT || pending.contains_key(&peer) {
            pending.insert(peer, Arc::new(bytes.map(<[u8]>::to_vec)));
            let _ = self.wake.try_send(());
        }
    }

    // A pending deletion is distinct from an ID that has no queued update.
    pub(super) fn load(&self, peer: u64, limit: usize) -> Option<Option<Vec<u8>>> {
        self.pending.lock().unwrap().get(&peer).map(|update| {
            update
                .as_deref()
                .map(|bytes| bytes[..bytes.len().min(limit)].to_vec())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coalesces_updates_even_when_the_write_queue_is_full() {
        let (wake, _receiver) = sync_channel(1);
        let writes = PeerWrites {
            pending: Pending::default(),
            wake,
        };
        for peer in 0..=(PENDING_LIMIT as u64) {
            writes.save(peer, Some(b"old"));
        }
        assert_eq!(writes.pending.lock().unwrap().len(), PENDING_LIMIT);
        assert!(writes.load(PENDING_LIMIT as u64, 3).is_none());
        writes.save(0, Some(b"newer"));
        assert_eq!(writes.load(0, 3).unwrap().unwrap(), b"new");
        writes.save(0, None);
        assert_eq!(writes.load(0, 3), Some(None));
    }
}
