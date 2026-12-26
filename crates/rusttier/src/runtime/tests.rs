//! Exercise persisted Moon and network membership state across runtime restarts.

use std::future::pending;

use super::*;
use crate::{IncomingPacket, OutgoingPacket};

struct NoWire;

impl WireTransport for NoWire {
    async fn receive(&self, _: &mut [u8]) -> io::Result<IncomingPacket> {
        pending().await
    }

    async fn send(&self, _: OutgoingPacket) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn pending_named_orbit_survives_restart_and_deorbit_discards_it() {
    let directory = tempfile::tempdir().unwrap();
    let open = || {
        NodeRuntime::start(
            crate::DirectoryStateStore::open(directory.path()).unwrap(),
            NoWire,
            NodeOptions::default(),
        )
    };
    let seed = 0x00a2_b3c4_d5e6;
    let world = crate::default_moon_id(seed).unwrap();
    let runtime = open().await.unwrap();
    let node = runtime.handle();
    node.configure_moon(world, Some(seed), Some("Office".into()), None)
        .await
        .unwrap();
    runtime.shutdown().await.unwrap();

    let runtime = open().await.unwrap();
    let node = runtime.handle();
    assert!(node.moons().await.unwrap().is_empty());
    let moons = node.managed_moons().await.unwrap();
    assert_eq!(moons.len(), 1);
    assert_eq!(moons[0].id, world);
    assert_eq!(moons[0].seed, Some(seed));
    assert_eq!(moons[0].name, "Office");
    assert!(moons[0].definition.is_none());
    node.deorbit(world).await.unwrap();
    runtime.shutdown().await.unwrap();

    let runtime = open().await.unwrap();
    assert!(runtime.handle().managed_moons().await.unwrap().is_empty());
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn imported_moon_preserves_cached_updates_and_can_be_retired_before_orbit() {
    use crate::{
        DirectoryStateStore, Identity, MoonRoot, WorldSigningKey, WorldType, moon_id, sign_world,
    };

    let directory = tempfile::tempdir().unwrap();
    let root = Identity::generate(None).unwrap();
    let world = root.address().as_u64();
    let roots = [MoonRoot {
        public_identity: root.public_string().unwrap(),
        stable_endpoints: vec!["192.0.2.9:9993".parse().unwrap()],
    }];
    let initial = WorldSigningKey::generate().unwrap();
    let next = WorldSigningKey::generate().unwrap();
    let original = sign_world(
        WorldType::Moon,
        world,
        1,
        &initial,
        next.public_key(),
        &roots,
    )
    .unwrap();
    let updated = sign_world(WorldType::Moon, world, 2, &next, next.public_key(), &roots).unwrap();
    let planet = sign_world(
        WorldType::Planet,
        world,
        2,
        &next,
        next.public_key(),
        &roots,
    )
    .unwrap();
    let mut trailing = original.clone();
    trailing.push(0);
    assert!(moon_id(&trailing).is_err());
    assert!(moon_id(&original[..original.len() - 1]).is_err());
    assert!(moon_id(&planet).is_err());
    assert_eq!(moon_id(&original).unwrap(), world);

    let runtime = NodeRuntime::start(
        DirectoryStateStore::open(directory.path()).unwrap(),
        NoWire,
        NodeOptions::default(),
    )
    .await
    .unwrap();
    let node = runtime.handle();
    assert!(
        node.install_moon(world ^ 1, original.clone())
            .await
            .is_err()
    );
    node.install_moon(world, updated.clone()).await.unwrap();
    node.install_moon(world, original.clone()).await.unwrap();
    let cache = directory
        .path()
        .join("moons.d")
        .join(format!("{world:016x}.moon"));
    assert_eq!(std::fs::read(&cache).unwrap(), updated);
    assert!(node.moons().await.unwrap().is_empty());
    #[cfg(feature = "moon-endpoints")]
    let (empty_revision, empty_roots) = node.moon_roots(0).await.unwrap();
    #[cfg(feature = "moon-endpoints")]
    assert!(empty_roots.is_empty());
    node.orbit(world, None).await.unwrap();
    #[cfg(feature = "moon-endpoints")]
    {
        let (revision, roots) = node.moon_roots(empty_revision).await.unwrap();
        assert_ne!(revision, empty_revision);
        assert_eq!(roots, [(world, root.address().as_u64())]);
        assert_eq!(node.moon_roots(revision).await.unwrap(), (revision, vec![]));
    }
    assert_eq!(node.moons().await.unwrap()[0].timestamp, 2);
    node.install_moon(world, original.clone()).await.unwrap();
    runtime.shutdown().await.unwrap();

    let runtime = NodeRuntime::start(
        DirectoryStateStore::open(directory.path()).unwrap(),
        NoWire,
        NodeOptions::default(),
    )
    .await
    .unwrap();
    let node = runtime.handle();
    assert_eq!(node.moons().await.unwrap()[0].timestamp, 2);
    node.deorbit(world).await.unwrap();
    node.install_moon(world, original).await.unwrap();
    assert!(cache.is_file());
    assert!(node.moons().await.unwrap().is_empty());
    node.deorbit(world).await.unwrap();
    assert!(!cache.exists());
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn moon_attachment_requires_the_same_signer_and_survives_key_rotation() {
    use crate::{
        DirectoryStateStore, Identity, MoonRoot, WorldSigningKey, WorldType, moon_id, sign_world,
        sign_world_with_endpoints,
    };
    use std::collections::BTreeMap;

    let directory = tempfile::tempdir().unwrap();
    let runtime = NodeRuntime::start(
        DirectoryStateStore::open(directory.path()).unwrap(),
        NoWire,
        NodeOptions::default(),
    )
    .await
    .unwrap();
    let node = runtime.handle();
    let root = Identity::generate(None).unwrap();
    let id = root.address().as_u64();
    let roots = [MoonRoot {
        public_identity: root.public_string().unwrap(),
        stable_endpoints: vec!["192.0.2.9:9993".parse().unwrap()],
    }];
    let signer = WorldSigningKey::generate().unwrap();
    let next = WorldSigningKey::generate().unwrap();
    let extra = BTreeMap::from([(id, vec!["tcp://root.example:443".parse().unwrap()])]);
    let bundled = sign_world_with_endpoints(
        WorldType::Moon,
        id,
        1,
        &signer,
        next.public_key(),
        &roots,
        &extra,
    )
    .unwrap();
    let standard_length = sign_world(WorldType::Moon, id, 1, &signer, next.public_key(), &roots)
        .unwrap()
        .len();
    let mut standard = bundled[..standard_length].to_vec();
    standard[standard_length - 2..].fill(0);
    assert_eq!(moon_id(&standard).unwrap(), id);
    node.configure_moon(id, None, None, Some(standard))
        .await
        .unwrap();
    assert!(!node.moons().await.unwrap()[0].has_endpoint_attachment);

    let mut tampered = bundled.clone();
    *tampered.last_mut().unwrap() ^= 1;
    assert!(
        node.configure_moon(id, None, None, Some(tampered))
            .await
            .is_err()
    );
    node.configure_moon(id, None, None, Some(bundled))
        .await
        .unwrap();
    assert_eq!(node.moons().await.unwrap()[0].extended_endpoints, extra);

    let unauthorized = sign_world_with_endpoints(
        WorldType::Moon,
        id,
        2,
        &signer,
        next.public_key(),
        &roots,
        &extra,
    )
    .unwrap();
    assert!(
        node.configure_moon(id, None, None, Some(unauthorized))
            .await
            .is_err()
    );
    let cleared = sign_world_with_endpoints(
        WorldType::Moon,
        id,
        2,
        &next,
        next.public_key(),
        &roots,
        &BTreeMap::from([(id, Vec::new())]),
    )
    .unwrap();
    node.configure_moon(id, None, None, Some(cleared.clone()))
        .await
        .unwrap();
    let moons = node.moons().await.unwrap();
    assert_eq!(moons[0].timestamp, 2);
    assert!(moons[0].has_endpoint_attachment);
    assert!(moons[0].extended_endpoints.is_empty());
    assert_eq!(
        std::fs::read(
            directory
                .path()
                .join("moons.d")
                .join(format!("{id:016x}.moon"))
        )
        .unwrap(),
        cleared
    );
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn paused_membership_retires_its_port_and_survives_restart() {
    const ID: u64 = 0xff00_00ff_ff00_0000;
    let directory = tempfile::tempdir().unwrap();
    let open = || {
        NodeRuntime::start(
            crate::DirectoryStateStore::open(directory.path()).unwrap(),
            NoWire,
            NodeOptions::default(),
        )
    };
    let runtime = open().await.unwrap();
    let node = runtime.handle();
    node.join(ID).await.unwrap();
    let mut old_port = node
        .ip_port_with_local_addresses(ID, Vec::new())
        .await
        .unwrap();
    node.set_network_enabled(ID, false).await.unwrap();
    assert!(old_port.receive_guarded().await.is_none());
    assert!(!node.memberships().borrow().contains(&ID));
    assert!(!node.network_memberships().await.unwrap()[0].enabled);
    runtime.shutdown().await.unwrap();

    let runtime = open().await.unwrap();
    let node = runtime.handle();
    assert!(node.network(ID).await.unwrap().is_none());
    assert_eq!(node.network_memberships().await.unwrap()[0].id, ID);
    assert!(!node.network_memberships().await.unwrap()[0].enabled);
    node.set_network_enabled(ID, true).await.unwrap();
    assert!(node.memberships().borrow().contains(&ID));
    assert!(node.network_memberships().await.unwrap()[0].enabled);
    node.set_network_enabled(ID, false).await.unwrap();
    node.leave(ID).await.unwrap();
    assert!(node.network_memberships().await.unwrap().is_empty());
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn signed_moon_metadata_failure_remains_readable_and_retryable() {
    use crate::{
        DirectoryStateStore, Identity, MoonRoot, StateKey, StateStore, WorldSigningKey, WorldType,
        sign_world,
    };
    struct StopAtMetadata(DirectoryStateStore, bool);
    impl StateStore for StopAtMetadata {
        fn load(&mut self, key: StateKey) -> std::io::Result<Option<Vec<u8>>> {
            self.0.load(key)
        }
        fn save(&mut self, key: StateKey, value: Option<&[u8]>) -> std::io::Result<()> {
            if matches!(key, StateKey::MoonOrbit(_)) && value.is_some() {
                if self.1 {
                    self.0.save(key, value)?;
                }
                return Err(std::io::Error::other("fixture metadata I/O"));
            }
            self.0.save(key, value)
        }
    }
    for published_before_error in [false, true] {
        let home = tempfile::tempdir().unwrap();
        let root = Identity::generate(None).unwrap();
        let world = root.address().as_u64();
        let signer = WorldSigningKey::generate().unwrap();
        let signed = sign_world(
            WorldType::Moon,
            world,
            7,
            &signer,
            signer.public_key(),
            &[MoonRoot {
                public_identity: root.public_string().unwrap(),
                stable_endpoints: vec!["192.0.2.9:9993".parse().unwrap()],
            }],
        )
        .unwrap();
        let world_path = home
            .path()
            .join("moons.d")
            .join(format!("{world:016x}.moon"));
        let open = || DirectoryStateStore::open(home.path()).unwrap();
        let runtime = NodeRuntime::start(
            StopAtMetadata(open(), published_before_error),
            NoWire,
            NodeOptions::default(),
        )
        .await
        .unwrap();
        let node = runtime.handle();
        let error = node
            .configure_moon(world, None, Some("Office".into()), Some(signed.clone()))
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("is installed. Orbit metadata durability could not be confirmed")
        );
        assert!(node.managed_moons().await.unwrap()[0].name.is_empty());
        assert_eq!(std::fs::read(&world_path).unwrap(), signed);
        runtime.shutdown().await.unwrap();

        let runtime = NodeRuntime::start(open(), NoWire, NodeOptions::default())
            .await
            .unwrap();
        let node = runtime.handle();
        assert_eq!(node.moons().await.unwrap()[0].timestamp, 7);
        assert_eq!(
            node.managed_moons().await.unwrap()[0].name,
            if published_before_error { "Office" } else { "" }
        );
        node.configure_moon(world, None, Some("Office".into()), None)
            .await
            .unwrap();
        assert_eq!(std::fs::read(&world_path).unwrap(), signed);
        runtime.shutdown().await.unwrap();

        let runtime = NodeRuntime::start(open(), NoWire, NodeOptions::default())
            .await
            .unwrap();
        let node = runtime.handle();
        assert_eq!(node.managed_moons().await.unwrap()[0].name, "Office");
        node.deorbit(world).await.unwrap();
        assert!(node.managed_moons().await.unwrap().is_empty());
        assert!(!world_path.exists());
        runtime.shutdown().await.unwrap();
        let runtime = NodeRuntime::start(open(), NoWire, NodeOptions::default())
            .await
            .unwrap();
        assert!(runtime.handle().managed_moons().await.unwrap().is_empty());
        runtime.shutdown().await.unwrap();
    }
}

#[test]
fn missing_ip_requests_rotate_past_unresponsive_peers_and_networks() {
    let cursor = AtomicU64::new(0);
    let mut networks = (1..=9)
        .map(|peer| (peer, vec![10]))
        .collect::<BTreeMap<_, _>>();
    networks.insert(9, vec![10, 11, 12]);
    let addresses = BTreeMap::from([(
        9,
        vec![crate::PeerNetworkIp {
            network_id: 11,
            address: "192.0.2.9".parse().unwrap(),
        }],
    )]);
    let first = missing_peer_ip_batch(&cursor, &networks, &addresses);
    assert_eq!(first.len(), 8);
    let second = missing_peer_ip_batch(&cursor, &networks, &addresses);
    assert_eq!(second.len(), 8);
    assert_eq!(&second[..2], &[(9, 10), (9, 12)]);
    assert!(!second.contains(&(9, 11)));
    networks.retain(|&peer, _| peer == 9);
    assert_eq!(
        missing_peer_ip_batch(&cursor, &networks, &addresses),
        [(9, 10), (9, 12)]
    );
    assert!(missing_peer_ip_batch(&cursor, &BTreeMap::new(), &addresses).is_empty());
}
