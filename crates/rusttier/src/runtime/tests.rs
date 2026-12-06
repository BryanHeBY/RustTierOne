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
