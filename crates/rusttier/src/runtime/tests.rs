//! Runtime lifecycle tests for importing and restoring Moon definitions.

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
