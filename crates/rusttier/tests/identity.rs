use std::collections::HashMap;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::time::{SystemTime, UNIX_EPOCH};

use rusttier::{DirectoryStateStore, Error, Node, NodeOptions, StateKey, StateStore};

struct MemoryStore<'a>(&'a mut HashMap<StateKey, Vec<u8>>);

impl StateStore for MemoryStore<'_> {
    fn load(&mut self, key: StateKey) -> io::Result<Option<Vec<u8>>> {
        Ok(self.0.get(&key).cloned())
    }

    fn save(&mut self, key: StateKey, value: Option<&[u8]>) -> io::Result<()> {
        match value {
            Some(value) => self.0.insert(key, value.to_vec()),
            None => self.0.remove(&key),
        };
        Ok(())
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap()
}

#[test]
fn restores_node_id_after_reopening() {
    let mut storage = HashMap::new();
    let first = Node::new(MemoryStore(&mut storage), NodeOptions::default(), now_ms()).unwrap();
    let id = first.id();
    assert!((1..(1 << 40)).contains(&id.as_u64()));
    drop(first);

    assert!(storage.contains_key(&StateKey::IdentitySecret));
    assert!(storage.contains_key(&StateKey::IdentityPublic));
    let second = Node::new(MemoryStore(&mut storage), NodeOptions::default(), now_ms()).unwrap();
    assert_eq!(second.id(), id);
}

#[test]
fn restores_identity_from_private_state_files() {
    let root = tempfile::tempdir().unwrap();
    let store = DirectoryStateStore::open(root.path()).unwrap();
    let first = Node::new(store, NodeOptions::default(), now_ms()).unwrap();
    let id = first.id();
    drop(first);

    let secret = root.path().join("identity.secret");
    let metadata = secret.metadata().unwrap();
    assert!(metadata.len() > 0);
    assert_eq!(metadata.permissions().mode() & 0o077, 0);
    assert!(root.path().join("identity.public").is_file());

    let store = DirectoryStateStore::open(root.path()).unwrap();
    let second = Node::new(store, NodeOptions::default(), now_ms()).unwrap();
    assert_eq!(second.id(), id);
}

#[test]
fn directory_store_excludes_another_owner_and_persists_deletion() {
    let root = tempfile::tempdir().unwrap();
    let key = StateKey::Network(0xabc);
    let mut store = DirectoryStateStore::open(root.path()).unwrap();
    assert!(matches!(
        DirectoryStateStore::open(root.path()),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock
    ));
    store.save(key, Some(b"configuration")).unwrap();
    assert!(
        root.path()
            .join("networks.d/0000000000000abc.conf")
            .is_file()
    );
    assert_eq!(
        store.load(key).unwrap().as_deref(),
        Some(&b"configuration"[..])
    );
    store.save(key, None).unwrap();
    store.save(key, None).unwrap();
    assert!(store.load(key).unwrap().is_none());
}

#[test]
fn failed_identity_read_never_writes_replacement_state() {
    #[derive(Default)]
    struct FailedRead {
        saved: usize,
    }

    impl StateStore for &mut FailedRead {
        fn load(&mut self, key: StateKey) -> io::Result<Option<Vec<u8>>> {
            assert_eq!(key, StateKey::IdentitySecret);
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "test store",
            ))
        }

        fn save(&mut self, _: StateKey, _: Option<&[u8]>) -> io::Result<()> {
            self.saved += 1;
            Ok(())
        }
    }

    let mut store = FailedRead::default();
    match Node::new(&mut store, NodeOptions::default(), now_ms()) {
        Err(Error::State(error)) => assert_eq!(error.kind(), io::ErrorKind::PermissionDenied),
        _ => panic!("expected a state error"),
    }
    assert_eq!(store.saved, 0);
}
