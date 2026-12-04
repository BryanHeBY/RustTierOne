//! Test native node identity lifecycle, persistent state, and synchronous host callbacks.

use std::cell::RefCell;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};
use std::rc::Rc;
use std::thread::{self, ThreadId};
#[cfg(unix)]
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

use rusttier::{
    DirectoryStateStore, Error, EthernetFrame, Host, Identity, NetworkConfig, NetworkStatus, Node,
    NodeOptions, OwnedFrame, PortOperation, StateKey, StateStore, WirePacket,
};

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

#[cfg(unix)]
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
    let encoded = std::fs::read(&secret).unwrap();
    let target = root.path().join("key-store.secret");
    std::fs::rename(&secret, &target).unwrap();
    symlink(&target, &secret).unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();

    let store = DirectoryStateStore::open(root.path()).unwrap();
    let second = Node::new(store, NodeOptions::default(), now_ms()).unwrap();
    assert_eq!(second.id(), id);
    assert!(secret.is_symlink());
    assert_eq!(
        target.metadata().unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(std::fs::read(&secret).unwrap() == encoded);
}

#[test]
fn restores_the_public_identity_from_a_valid_private_key() {
    let home = tempfile::tempdir().unwrap();
    let store = DirectoryStateStore::open(home.path()).unwrap();
    let first = Node::new(store, NodeOptions::default(), now_ms()).unwrap();
    let status = first.status();
    drop(first);
    let secret = home.path().join("identity.secret");
    let original = std::fs::read(&secret).unwrap();
    let public = home.path().join("identity.public");
    let canonical = status.public_identity.as_bytes();
    let oversized = vec![b'x'; 4096];

    for saved in [
        None,
        Some(&canonical[..10]),
        Some(&oversized),
        Some(b"stale"),
    ] {
        if let Some(bytes) = saved {
            std::fs::write(&public, bytes).unwrap();
        } else {
            std::fs::remove_file(&public).unwrap();
        }
        let store = DirectoryStateStore::open(home.path()).unwrap();
        let node = Node::new(store, NodeOptions::default(), now_ms()).unwrap();
        assert_eq!(node.id(), status.id);
        assert_eq!(std::fs::read(&public).unwrap(), canonical);
        assert!(std::fs::read(&secret).unwrap() == original);
    }
}

#[test]
fn rejects_invalid_private_identities_without_replacing_them() {
    let home = tempfile::tempdir().unwrap();
    let store = DirectoryStateStore::open(home.path()).unwrap();
    let first = Node::new(store, NodeOptions::default(), now_ms()).unwrap();
    let public = first.status().public_identity;
    drop(first);
    let secret_file = home.path().join("identity.secret");
    let public_file = home.path().join("identity.public");
    let original_public = std::fs::read(&public_file).unwrap();
    let valid_secret = std::fs::read_to_string(&secret_file).unwrap();
    let (_, private) = valid_secret.rsplit_once(':').unwrap();
    let other_secret = Identity::generate(None).unwrap().secret_string().unwrap();
    let (_, other_private) = other_secret.rsplit_once(':').unwrap();
    let middle = private.len() / 2;
    let malformed = "invalid identity".to_owned();
    let bad_dh = format!(
        "{public}:{}{}",
        &other_private[..middle],
        &private[middle..]
    );
    let bad_signing = format!(
        "{public}:{}{}",
        &private[..middle],
        &other_private[middle..]
    );

    let public_identity: Identity = public.parse().unwrap();
    assert!(public_identity.validate().unwrap());
    for mismatched in [&bad_dh, &bad_signing] {
        let identity: Identity = mismatched.parse().unwrap();
        assert!(!identity.validate().unwrap());
    }
    for invalid in [String::new(), public, malformed, bad_dh, bad_signing] {
        std::fs::write(&secret_file, invalid.as_bytes()).unwrap();
        let store = DirectoryStateStore::open(home.path()).unwrap();
        assert!(matches!(
            Node::new(store, NodeOptions::default(), now_ms()),
            Err(Error::InvalidIdentity)
        ));
        assert!(std::fs::read(&secret_file).unwrap() == invalid.as_bytes());
        assert_eq!(std::fs::read(&public_file).unwrap(), original_public);
    }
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

#[cfg(unix)]
#[test]
fn directory_store_rejects_a_fifo_without_a_writer() {
    let home = tempfile::tempdir().unwrap();
    let mut store = DirectoryStateStore::open(home.path()).unwrap();
    let path = home.path().join("planet");
    let path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: The CString points to a live, null-terminated path in the fixture directory.
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    assert_eq!(
        store.load(StateKey::Planet).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

#[cfg(unix)]
#[test]
fn directory_store_retires_alternate_network_and_moon_filenames() {
    let root = tempfile::tempdir().unwrap();
    let mut store = DirectoryStateStore::open(root.path()).unwrap();
    let id = 0x0123456789abcdef;
    for (key, directory, suffix) in [
        (StateKey::Network(id), "networks.d", "conf"),
        (StateKey::Moon(id), "moons.d", "moon"),
    ] {
        let directory = root.path().join(directory);
        std::fs::create_dir(&directory).unwrap();
        let canonical = directory.join(format!("{id:016x}.{suffix}"));
        let upper = directory.join(format!("{id:016X}.{suffix}"));
        let mixed = directory.join(format!("0123456789abCDef.{suffix}"));
        let backup = directory.join(format!("{id:016X}.{suffix}.bak"));
        std::fs::write(&backup, b"old state").unwrap();
        symlink(&backup, &upper).unwrap();
        assert_eq!(store.load(key).unwrap().unwrap(), b"old state");

        // A lookup can follow the symlink, while creating a new file must
        // detect an existing directory entry with either spelling.
        let distinct_names = match std::fs::File::options()
            .write(true)
            .create_new(true)
            .open(&canonical)
        {
            Ok(mut file) => {
                std::io::Write::write_all(&mut file, b"preferred state").unwrap();
                assert_eq!(store.load(key).unwrap().unwrap(), b"preferred state");
                true
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => false,
            Err(error) => panic!("could not create canonical state: {error}"),
        };
        store
            .save(key, Some(b"updated state"))
            .unwrap_or_else(|error| {
                let entries: Vec<_> = std::fs::read_dir(&directory)
                    .unwrap()
                    .map(|entry| entry.unwrap().file_name())
                    .collect();
                panic!("could not replace {key:?} among {entries:?}: {error}");
            });
        assert_eq!(store.load(key).unwrap().unwrap(), b"updated state");
        if distinct_names {
            assert_eq!(std::fs::read(&canonical).unwrap(), b"updated state");
            assert!(!upper.is_symlink());
            symlink(&backup, &upper).unwrap();
            symlink("missing", &mixed).unwrap();
        }

        store.save(key, None).unwrap();
        assert!(store.load(key).unwrap().is_none());
        for path in [canonical, upper, mixed] {
            assert!(
                matches!(path.symlink_metadata(), Err(error) if error.kind() == io::ErrorKind::NotFound)
            );
        }
        assert_eq!(std::fs::read(&backup).unwrap(), b"old state");
    }
    assert!(store.remembered_networks().unwrap().is_empty());
    assert!(store.remembered_moons().unwrap().is_empty());
}

#[test]
fn shares_the_upstream_peer_cache_and_migrates_older_rusttier_entries() {
    let root = tempfile::tempdir().unwrap();
    let mut store = DirectoryStateStore::open(root.path()).unwrap();
    let key = StateKey::Peer(0x123456789a);
    let legacy = root.path().join("peers.d/123456789a");
    let canonical = legacy.with_extension("peer");
    std::fs::create_dir(legacy.parent().unwrap()).unwrap();
    std::fs::write(&legacy, b"RustTier cache").unwrap();
    assert_eq!(store.load(key).unwrap().unwrap(), b"RustTier cache");
    std::fs::write(&canonical, b"ZeroTier cache").unwrap();
    assert_eq!(store.load(key).unwrap().unwrap(), b"ZeroTier cache");

    store.save(key, Some(b"updated cache")).unwrap();
    assert_eq!(std::fs::read(&canonical).unwrap(), b"updated cache");
    assert!(!legacy.exists());
    std::fs::write(&legacy, b"obsolete cache").unwrap();
    store.save(key, None).unwrap();
    assert!(store.load(key).unwrap().is_none());
    assert!(!legacy.exists() && !canonical.exists());
}

#[cfg(unix)]
#[test]
fn peer_cache_pruning_checks_age_name_and_type() {
    let home = tempfile::tempdir().unwrap();
    let store = DirectoryStateStore::open(home.path()).unwrap();
    let peers = home.path().join("peers.d");
    std::fs::create_dir(&peers).unwrap();
    let cutoff = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let stale = cutoff - Duration::from_secs(1);
    for (name, modified) in [
        ("0123456789.peer", stale),
        ("0123456789", stale),
        ("012345678a.peer", cutoff),
        ("012345678b", cutoff + Duration::from_secs(1)),
        ("notes.peer", stale),
    ] {
        let file = std::fs::File::create(peers.join(name)).unwrap();
        file.set_modified(modified).unwrap();
    }
    let link = peers.join("012345678c.peer");
    std::os::unix::fs::symlink("notes.peer", &link).unwrap();
    let subdirectory = peers.join("012345678d.peer");
    std::fs::create_dir(&subdirectory).unwrap();

    assert_eq!(
        store.try_clone().unwrap().prune_peer_cache(cutoff).unwrap(),
        2
    );
    assert!(!peers.join("0123456789.peer").exists());
    assert!(!peers.join("0123456789").exists());
    for name in ["012345678a.peer", "012345678b", "notes.peer"] {
        assert!(peers.join(name).is_file());
    }
    assert!(link.is_symlink());
    assert!(subdirectory.is_dir());
    assert_eq!(store.prune_peer_cache(cutoff).unwrap(), 0);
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

#[test]
fn oversized_caches_do_not_prevent_recovering_node_and_network_state() {
    let home = tempfile::tempdir().unwrap();
    let mut store = DirectoryStateStore::open(home.path()).unwrap();
    let network = 0x123456789a000001;
    let moon = 0x123456789a;
    let oversized = vec![0; 1024 * 1024];
    for key in [
        StateKey::Planet,
        StateKey::Moon(moon),
        StateKey::Network(network),
    ] {
        store.save(key, Some(&oversized)).unwrap();
    }

    let mut node = Node::with_host(
        store,
        RecordingHost(Rc::default()),
        NodeOptions::default(),
        now_ms(),
    )
    .unwrap();
    assert_ne!(node.topology_status().unwrap().planet_world_id, 0);
    node.orbit(moon, None).unwrap();
    assert!(node.moons().unwrap().is_empty());
    node.join(network).unwrap();
    assert_eq!(
        node.network(network).unwrap().status,
        NetworkStatus::RequestingConfiguration
    );
}

#[test]
fn oversized_private_identity_is_rejected_without_replacement() {
    let home = tempfile::tempdir().unwrap();
    let store = DirectoryStateStore::open(home.path()).unwrap();
    drop(Node::new(store, NodeOptions::default(), now_ms()).unwrap());
    let secret = home.path().join("identity.secret");
    let mut oversized = std::fs::read(&secret).unwrap();
    oversized.resize(1024 * 1024, 0);
    std::fs::write(&secret, &oversized).unwrap();

    let store = DirectoryStateStore::open(home.path()).unwrap();
    assert!(matches!(
        Node::new(store, NodeOptions::default(), now_ms()),
        Err(Error::State(error)) if error.kind() == io::ErrorKind::InvalidData
    ));
    assert_eq!(std::fs::read(&secret).unwrap(), oversized);
}

#[derive(Default)]
struct HostObserved {
    wire: Vec<SocketAddr>,
    ports: Vec<(PortOperation, NetworkConfig)>,
    frames: Vec<(ThreadId, u64, OwnedFrame)>,
}

struct RecordingHost(Rc<RefCell<HostObserved>>);

impl Host for RecordingHost {
    fn send_wire(&mut self, packet: WirePacket<'_>) -> io::Result<()> {
        self.0.borrow_mut().wire.push(packet.remote);
        Ok(())
    }

    fn deliver_frame(&mut self, network: u64, frame: EthernetFrame<'_>) {
        self.0.borrow_mut().frames.push((
            thread::current().id(),
            network,
            OwnedFrame {
                source: frame.source,
                destination: frame.destination,
                ether_type: frame.ether_type,
                vlan_id: frame.vlan_id,
                payload: frame.payload.to_vec(),
            },
        ));
    }

    fn configure_port(
        &mut self,
        operation: PortOperation,
        config: NetworkConfig,
    ) -> io::Result<()> {
        self.0.borrow_mut().ports.push((operation, config));
        Ok(())
    }
}

#[test]
fn drives_network_membership_and_native_timers_with_a_rust_host() {
    let observed = Rc::new(RefCell::new(HostObserved::default()));
    let mut storage = HashMap::new();
    let now = now_ms();
    let mut node = Node::with_host(
        MemoryStore(&mut storage),
        RecordingHost(observed.clone()),
        NodeOptions::default(),
        now,
    )
    .unwrap();

    let network = 0x123456789a000001;
    node.join(network).unwrap();
    let config = node.network(network).unwrap();
    assert_eq!(config.id, network);
    assert_eq!(config.status, NetworkStatus::RequestingConfiguration);
    assert_eq!(observed.borrow().ports[0].0, PortOperation::Up);
    let deadline = node.background_tasks(now).unwrap();
    assert!(deadline > now);
    assert!(!observed.borrow().wire.is_empty());

    node.leave(network).unwrap();
    assert!(node.network(network).is_none());
    assert_eq!(
        observed.borrow().ports.last().unwrap().0,
        PortOperation::Destroy
    );
    drop(node);
    assert!(!storage.contains_key(&StateKey::Network(network)));
}

#[test]
fn delivers_local_loopback_and_neighbor_advertisements_on_the_owner_thread() {
    let observed = Rc::new(RefCell::new(HostObserved::default()));
    let mut storage = HashMap::new();
    let now = now_ms();
    let mut node = Node::with_host(
        MemoryStore(&mut storage),
        RecordingHost(observed.clone()),
        NodeOptions::default(),
        now,
    )
    .unwrap();
    let network = 0xff0a000000000001;
    node.join(network).unwrap();
    node.request_network_configuration(network).unwrap();
    let config = node.network(network).unwrap();
    assert_eq!(config.status, NetworkStatus::Ok);
    let mut deadline = 0;
    node.send_frame(
        now,
        network,
        EthernetFrame {
            source: config.mac,
            destination: config.mac,
            ether_type: 0x0800,
            vlan_id: 3,
            payload: b"local frame",
        },
        &mut deadline,
    )
    .unwrap();

    let local = config
        .assigned_addresses
        .iter()
        .find_map(|prefix| match prefix.address {
            IpAddr::V6(address) => Some(address.octets()),
            IpAddr::V4(_) => None,
        })
        .unwrap();
    let mut target = local;
    // A different node address on the same 6plane network.
    target[9] ^= 1;
    let multicast = [0x33, 0x33, 0xff, target[13], target[14], target[15]];
    let mut solicitation = [0_u8; 64];
    solicitation[0] = 0x60;
    solicitation[5] = 24;
    solicitation[6] = 58;
    solicitation[7] = 255;
    solicitation[8..24].copy_from_slice(&local);
    solicitation[24..40].copy_from_slice(&[
        0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, target[13], target[14], target[15],
    ]);
    solicitation[40] = 135;
    solicitation[48..64].copy_from_slice(&target);
    node.send_frame(
        now,
        network,
        EthernetFrame {
            source: config.mac,
            destination: multicast,
            ether_type: 0x86dd,
            vlan_id: 0,
            payload: &solicitation,
        },
        &mut deadline,
    )
    .unwrap();

    let observed = observed.borrow();
    let replies = &observed.frames;
    assert_eq!(replies.len(), 2);
    for (thread, id, _) in replies {
        assert_eq!(*thread, thread::current().id());
        assert_eq!(*id, network);
    }
    let loopback = &replies[0].2;
    assert_eq!(loopback.source, config.mac);
    assert_eq!(loopback.destination, config.mac);
    assert_eq!(loopback.ether_type, 0x0800);
    assert_eq!(loopback.vlan_id, 3);
    assert_eq!(loopback.payload, b"local frame");
    let advertisement = &replies[1].2;
    assert_eq!(advertisement.ether_type, 0x86dd);
    assert_eq!(advertisement.destination, config.mac);
    assert_eq!(advertisement.payload[40], 136);
    assert_eq!(advertisement.payload[48..64], target);
    assert_eq!(advertisement.payload[66..72], advertisement.source);
}

#[test]
fn delivers_sso_parameters_with_the_first_network_configuration_callback() {
    let now = now_ms();
    let mut storage = HashMap::new();
    let node = Node::new(MemoryStore(&mut storage), NodeOptions::default(), now).unwrap();
    let id = node.id();
    drop(node);

    let legacy = 0x123456789a000001;
    let modern = 0x123456789a000002;
    let expires = now + 120_000;
    let login = "https://login.example.invalid/start";
    for (network, fields) in [
        (legacy, format!("ssov=0\naurl={login}\naexpt={expires:x}")),
        (modern, "ssov=1\niurl=https://issuer.example.invalid\nssoce=https://controller.example.invalid/sso\nsson=fixture-nonce\nssos=fixture-state\nssocid=fixture-client\nssop=keycloak".to_owned()),
    ] {
        let saved = format!("v=7\nnwid={network:016x}\nid={id}\nr=1\nts={now:x}\nt=1\nmtu=5dc\nssoe=1\n{fields}");
        storage.insert(StateKey::Network(network), saved.into_bytes());
    }
    let observed = Rc::new(RefCell::new(HostObserved::default()));
    let mut node = Node::with_host(
        MemoryStore(&mut storage),
        RecordingHost(observed.clone()),
        NodeOptions::default(),
        now,
    )
    .unwrap();
    node.join(legacy).unwrap();
    node.join(modern).unwrap();

    let observed = observed.borrow();
    let (_, config) = observed
        .ports
        .iter()
        .find(|(operation, config)| *operation == PortOperation::Up && config.id == legacy)
        .unwrap();
    assert_eq!(config.authentication_url, login);
    let sso = config.sso.as_ref().unwrap();
    assert_eq!(sso.version, 0);
    assert_eq!(sso.expires_at_ms, expires as u64);
    assert!(sso.oidc.is_none());

    let (_, config) = observed
        .ports
        .iter()
        .find(|(operation, config)| *operation == PortOperation::Up && config.id == modern)
        .unwrap();
    let sso = config.sso.as_ref().unwrap();
    assert_eq!(sso.version, 1);
    let challenge = sso.oidc.as_ref().unwrap();
    assert_eq!(challenge.issuer_url, "https://issuer.example.invalid");
    assert_eq!(
        challenge.authorization_service_url,
        "https://controller.example.invalid/sso"
    );
    assert_eq!(challenge.client_id, "fixture-client");
    assert_eq!(challenge.provider, "keycloak");
    assert_eq!(challenge.nonce, "fixture-nonce");
    assert_eq!(challenge.state, "fixture-state");
}
