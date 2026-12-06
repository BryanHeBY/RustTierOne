//! Exercise asynchronous node membership, port lifetimes, and command scheduling.

use std::collections::BTreeSet;
use std::future::pending;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use rusttier::{
    AddressPrefix, DirectoryStateStore, IncomingPacket, MulticastSubscription, NetworkStatus,
    NodeOptions, NodeRuntime, OutgoingPacket, OwnedFrame, PeerRole, RuntimeError, StateKey,
    StateStore, TransportMetrics, WireTransport, export_metrics,
};
use tokio::sync::{Notify, mpsc};
use tokio::time::timeout;

struct HeldEgress(mpsc::UnboundedSender<OutgoingPacket>);

impl WireTransport for HeldEgress {
    async fn receive(&self, _: &mut [u8]) -> io::Result<IncomingPacket> {
        pending().await
    }

    async fn send(&self, packet: OutgoingPacket) -> io::Result<()> {
        let _ = self.0.send(packet);
        pending().await
    }
}

struct FailedIngress(Arc<Notify>);

impl WireTransport for FailedIngress {
    async fn receive(&self, _: &mut [u8]) -> io::Result<IncomingPacket> {
        self.0.notified().await;
        Err(io::ErrorKind::ConnectionReset.into())
    }

    async fn send(&self, _: OutgoingPacket) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn stopping_is_observable_without_consuming_the_error() {
    let directory = tempfile::tempdir().unwrap();
    let failure = Arc::new(Notify::new());
    let runtime = NodeRuntime::start(
        DirectoryStateStore::open(directory.path()).unwrap(),
        FailedIngress(failure.clone()),
        NodeOptions::default(),
    )
    .await
    .unwrap();
    let node = runtime.handle();
    failure.notify_one();
    timeout(Duration::from_secs(5), node.wait_for_stop())
        .await
        .unwrap();
    assert!(matches!(node.status().await, Err(RuntimeError::Closed)));
    assert!(matches!(
        runtime.shutdown().await,
        Err(RuntimeError::Io(error)) if error.kind() == io::ErrorKind::ConnectionReset
    ));
}

#[tokio::test]
async fn restores_membership_and_exposes_owned_client_status() {
    let directory = tempfile::tempdir().unwrap();
    let (tx, _outgoing) = mpsc::unbounded_channel();
    let network = 0x123456789a000001;
    let mut store = DirectoryStateStore::open(directory.path()).unwrap();
    store.save(StateKey::Network(network), Some(&[])).unwrap();
    let saved = directory.path().join("networks.d/123456789a000001.conf");
    let legacy = directory.path().join("networks.d/123456789A000001.conf");
    std::fs::rename(&saved, &legacy).unwrap();
    let runtime = NodeRuntime::start(store, HeldEgress(tx.clone()), NodeOptions::default())
        .await
        .unwrap();
    let node = runtime.handle();
    let mut memberships = node.memberships();
    assert!(memberships.borrow_and_update().contains(&network));

    let status = node.status().await.unwrap();
    assert_eq!(status.id, node.id());
    assert!(
        status
            .public_identity
            .starts_with(&format!("{}:0:", status.id))
    );
    assert!(!status.online);
    assert!(
        node.peers()
            .await
            .unwrap()
            .iter()
            .any(|peer| peer.role == PeerRole::Planet)
    );
    let networks = node.networks().await.unwrap();
    assert_eq!(networks.len(), 1);
    assert_eq!(networks[0].id, network);
    assert_eq!(networks[0].status, NetworkStatus::RequestingConfiguration);
    assert!(networks[0].name.is_empty());
    assert!(networks[0].assigned_addresses.is_empty());
    let port = node.frame_port(network).await.unwrap();
    assert_eq!(port.configuration().borrow().as_ref().unwrap().id, network);
    node.leave(network).await.unwrap();
    memberships.changed().await.unwrap();
    assert!(memberships.borrow().is_empty());
    runtime.shutdown().await.unwrap();

    let store = DirectoryStateStore::open(directory.path()).unwrap();
    let runtime = NodeRuntime::start(store, HeldEgress(tx), NodeOptions::default())
        .await
        .unwrap();
    assert_eq!(runtime.handle().id(), status.id);
    assert!(runtime.handle().networks().await.unwrap().is_empty());
    assert!(!saved.exists() && !legacy.exists());
    runtime.shutdown().await.unwrap();
}

#[cfg(feature = "peer-speed-test")]
#[tokio::test]
async fn time_only_measurements_require_network_authorization() {
    use rusttier::{PeerMeasurementMode, PeerSpeedTestError, PeerSpeedTestOptions};

    let directory = tempfile::tempdir().unwrap();
    let (tx, _outgoing) = mpsc::unbounded_channel();
    let runtime = NodeRuntime::start(
        DirectoryStateStore::open(directory.path()).unwrap(),
        HeldEgress(tx),
        NodeOptions::default(),
    )
    .await
    .unwrap();
    let node = runtime.handle();
    let peer = if node.id().as_u64() == 1 { 2 } else { 1 };
    let network = 0x123456789a000001;
    let options = PeerSpeedTestOptions::unpaced(500);

    assert!(matches!(
        node.peer_measurement_with_progress(
            peer,
            network,
            options,
            PeerMeasurementMode::Both,
            None
        )
        .await,
        Err(PeerSpeedTestError::Unauthorized)
    ));
    #[cfg(feature = "moon-endpoints")]
    {
        let endpoint =
            rusttier::ResolvedMoonEndpoint::udp(1, peer, "127.0.0.1:9993".parse().unwrap());
        assert!(matches!(
            node.moon_measurement_with_progress(
                endpoint,
                network,
                options,
                PeerMeasurementMode::Both,
                None
            )
            .await,
            Err(PeerSpeedTestError::Unauthorized)
        ));
        assert!(matches!(
            node.moon_speed_test(endpoint, network, options).await,
            Err(PeerSpeedTestError::InvalidOptions)
        ));
    }
    assert!(matches!(
        node.peer_speed_test(peer, network, options).await,
        Err(PeerSpeedTestError::InvalidOptions)
    ));
    runtime.shutdown().await.unwrap();
}

fn frame() -> OwnedFrame {
    OwnedFrame {
        source: [2, 0, 0, 0, 0, 1],
        destination: [2, 0, 0, 0, 0, 2],
        ether_type: 0x0800,
        vlan_id: 0,
        payload: vec![0; 40],
    }
}

#[tokio::test]
async fn ip_port_releases_its_network_binding_with_a_sender_still_alive() {
    let directory = tempfile::tempdir().unwrap();
    let (tx, _outgoing) = mpsc::unbounded_channel();
    let runtime = NodeRuntime::start(
        DirectoryStateStore::open(directory.path()).unwrap(),
        HeldEgress(tx),
        NodeOptions::default(),
    )
    .await
    .unwrap();
    let node = runtime.handle();
    let network = 0xff0a000000000001;
    let port = node.ip_port(network).await.unwrap();
    let sender = port.sender();
    assert_eq!(
        sender.send(Vec::new()).await.unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
    assert!(
        matches!(node.frame_port(network).await, Err(RuntimeError::PortInUse(id)) if id == network)
    );
    port.shutdown().await.unwrap();
    assert_eq!(
        sender.send(Vec::new()).await.unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    let replacement = node.frame_port(network).await.unwrap();
    drop(replacement);
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn leaving_network_closes_ip_port_cleanly_and_allows_rebinding() {
    let directory = tempfile::tempdir().unwrap();
    let (tx, _outgoing) = mpsc::unbounded_channel();
    let runtime = NodeRuntime::start(
        DirectoryStateStore::open(directory.path()).unwrap(),
        HeldEgress(tx),
        NodeOptions::default(),
    )
    .await
    .unwrap();
    let node = runtime.handle();
    let network = 0xff0a000000000c01;
    let group = "239.66.33.44".parse().unwrap();
    let subscription = MulticastSubscription {
        mac: [1, 0, 0x5e, 0x42, 0x21, 0x2c],
        adi: 0,
    };
    let joined = async || {
        node.join(network).await.unwrap();
        node.request_network_configuration(network).await.unwrap();
        let port = node.ip_port(network).await.unwrap();
        port.sender()
            .set_multicast_groups(BTreeSet::from([group]))
            .await
            .unwrap();
        port
    };
    let mut waiting_port = node.ip_port(network).await.unwrap();
    node.leave(network).await.unwrap();
    assert!(
        timeout(Duration::from_secs(2), waiting_port.receive())
            .await
            .unwrap()
            .is_none()
    );
    waiting_port.shutdown().await.unwrap();
    let mut port = joined().await;

    for _ in 0..8 {
        let sender = port.sender();
        node.leave(network).await.unwrap();
        assert!(port.configuration().borrow().is_none());
        assert!(
            timeout(Duration::from_secs(2), port.receive())
                .await
                .unwrap()
                .is_none()
        );
        let replacement = joined().await;
        assert_eq!(
            sender.multicast(group, false).await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        port.shutdown().await.unwrap();
        let config = node.network(network).await.unwrap().unwrap();
        assert_eq!(config.status, NetworkStatus::Ok);
        assert!(config.multicast_subscriptions.contains(&subscription));
        port = replacement;
    }
    port.shutdown().await.unwrap();
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn ip_port_reloads_host_addresses_without_changing_controller_assignments() {
    let directory = tempfile::tempdir().unwrap();
    let (tx, _outgoing) = mpsc::unbounded_channel();
    let runtime = NodeRuntime::start(
        DirectoryStateStore::open(directory.path()).unwrap(),
        HeldEgress(tx),
        NodeOptions::default(),
    )
    .await
    .unwrap();
    let node = runtime.handle();
    let network = 0xff0a000000000001;
    node.join(network).await.unwrap();
    node.request_network_configuration(network).await.unwrap();
    let port = node
        .ip_port_with_local_addresses(network, Vec::new())
        .await
        .unwrap();
    let sender = port.sender();
    let configuration = port.configuration();
    let controller_addresses = {
        let snapshot = configuration.borrow();
        let config = snapshot.as_ref().unwrap();
        assert_eq!(config.status, NetworkStatus::Ok);
        config.assigned_addresses.clone()
    };
    assert!(
        controller_addresses
            .iter()
            .any(|prefix| prefix.address.is_ipv4())
    );
    let mut packet = vec![0; 20];
    packet[0] = 0x45;
    packet[3] = 20;
    packet[12..16].copy_from_slice(&[10, 10, 10, 1]);
    packet[16..20].copy_from_slice(&[192, 0, 2, 10]);
    // A send can reach the adapter before it sees the authorization change.
    let unavailable = timeout(Duration::from_secs(2), async {
        loop {
            let error = sender.send(packet.clone()).await.unwrap_err().kind();
            if error != io::ErrorKind::NotConnected {
                break error;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(unavailable, io::ErrorKind::AddrNotAvailable);

    let invalid = AddressPrefix {
        address: "10.10.10.1".parse().unwrap(),
        prefix_len: 33,
    };
    assert_eq!(
        sender
            .set_local_addresses(Some(vec![invalid]))
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    sender.set_local_addresses(None).await.unwrap();
    let mut pending = Box::pin(sender.send(packet));
    assert!(
        timeout(Duration::from_millis(50), &mut pending)
            .await
            .is_err()
    );
    sender.set_local_addresses(Some(Vec::new())).await.unwrap();
    let canceled = timeout(Duration::from_secs(1), &mut pending)
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(canceled.kind(), io::ErrorKind::NetworkUnreachable);
    assert_eq!(
        configuration.borrow().as_ref().unwrap().assigned_addresses,
        controller_addresses
    );
    port.shutdown().await.unwrap();
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn ip_port_replaces_multicast_groups_and_retains_shared_mac_membership() {
    let directory = tempfile::tempdir().unwrap();
    let (tx, _outgoing) = mpsc::unbounded_channel();
    let runtime = NodeRuntime::start(
        DirectoryStateStore::open(directory.path()).unwrap(),
        HeldEgress(tx),
        NodeOptions::default(),
    )
    .await
    .unwrap();
    let node = runtime.handle();
    let network = 0xff0a000000000a01;
    node.join(network).await.unwrap();
    let port = node.ip_port(network).await.unwrap();
    // Generate the native ad-hoc configuration directly. The periodic core
    // configuration request can take the full five-second ping interval.
    node.request_network_configuration(network).await.unwrap();
    assert_eq!(
        port.configuration().borrow().as_ref().unwrap().status,
        NetworkStatus::Ok
    );
    // The adapter observes authorization independently. Apply its default
    // address groups before measuring the subscription count.
    port.set_local_addresses(None).await.unwrap();
    let sender = port.sender();
    let count = || {
        let metric =
            format!("zt_network_multicast_groups_subscribed{{network_id=\"{network:016x}\"}} ");
        let metrics =
            String::from_utf8(export_metrics(TransportMetrics::default()).unwrap()).unwrap();
        metrics
            .lines()
            .find_map(|line| line.strip_prefix(&metric))
            .unwrap()
            .parse::<u32>()
            .unwrap()
    };
    let baseline = count();
    let ipv4 = "239.192.66.43".parse().unwrap();
    let alias = "239.64.66.43".parse().unwrap();
    let ipv6 = "ff15::1942".parse().unwrap();
    let v4_group = MulticastSubscription {
        mac: [1, 0, 0x5e, 0x40, 0x42, 0x2b],
        adi: 0,
    };
    let v6_group = MulticastSubscription {
        mac: [0x33, 0x33, 0, 0, 0x19, 0x42],
        adi: 0,
    };
    let subscriptions = async || {
        node.network(network)
            .await
            .unwrap()
            .unwrap()
            .multicast_subscriptions
    };
    sender
        .set_multicast_groups(BTreeSet::from([ipv4, alias, ipv6]))
        .await
        .unwrap();
    assert_eq!(count(), baseline + 2);
    let groups = subscriptions().await;
    assert_eq!(groups.iter().filter(|group| **group == v4_group).count(), 1);
    assert!(groups.contains(&v6_group));
    assert_eq!(
        node.networks().await.unwrap()[0].multicast_subscriptions,
        groups
    );
    sender
        .set_multicast_groups(BTreeSet::from([alias]))
        .await
        .unwrap();
    assert_eq!(count(), baseline + 1);
    let groups = subscriptions().await;
    assert!(groups.contains(&v4_group));
    assert!(!groups.contains(&v6_group));
    let invalid = "127.0.0.1".parse().unwrap();
    assert_eq!(
        sender
            .set_multicast_groups(BTreeSet::from([invalid]))
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(count(), baseline + 1);
    node.multicast(network, v4_group.mac, v4_group.adi, true)
        .await
        .unwrap();
    sender.set_multicast_groups(BTreeSet::new()).await.unwrap();
    assert_eq!(count(), baseline + 1);
    assert!(subscriptions().await.contains(&v4_group));
    node.multicast(network, v4_group.mac, v4_group.adi, false)
        .await
        .unwrap();
    assert_eq!(count(), baseline);
    assert!(!subscriptions().await.contains(&v4_group));
    port.shutdown().await.unwrap();
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn dropping_a_frame_port_releases_only_its_multicast_subscriptions() {
    let directory = tempfile::tempdir().unwrap();
    let (tx, _outgoing) = mpsc::unbounded_channel();
    let runtime = NodeRuntime::start(
        DirectoryStateStore::open(directory.path()).unwrap(),
        HeldEgress(tx),
        NodeOptions::default(),
    )
    .await
    .unwrap();
    let node = runtime.handle();
    let network = 0xff0a000000000b01;
    node.join(network).await.unwrap();
    node.request_network_configuration(network).await.unwrap();
    let port = node.frame_port(network).await.unwrap();
    let mac = [1, 0, 0x5e, 0x40, 0x42, 0x2c];

    port.multicast(mac, 0, true).await.unwrap();
    port.multicast(mac, 1, true).await.unwrap();
    node.multicast(network, mac, 0, true).await.unwrap();
    node.multicast(network, mac, 0, false).await.unwrap();
    let subscriptions = async || {
        node.network(network)
            .await
            .unwrap()
            .unwrap()
            .multicast_subscriptions
    };
    assert!(
        subscriptions()
            .await
            .contains(&MulticastSubscription { mac, adi: 0 })
    );
    node.multicast(network, mac, 0, true).await.unwrap();
    let mut configuration = port.configuration();
    drop(port);
    timeout(Duration::from_secs(2), async {
        while configuration.changed().await.is_ok() {}
    })
    .await
    .unwrap();
    let replacement = node.frame_port(network).await.unwrap();
    let groups = subscriptions().await;
    assert!(groups.contains(&MulticastSubscription { mac, adi: 0 }));
    assert!(!groups.contains(&MulticastSubscription { mac, adi: 1 }));
    replacement.multicast(mac, 1, true).await.unwrap();
    drop(replacement);
    let replacement = node.frame_port(network).await.unwrap();
    assert!(
        !subscriptions()
            .await
            .contains(&MulticastSubscription { mac, adi: 1 })
    );
    node.leave(network).await.unwrap();
    drop(replacement);
    node.join(network).await.unwrap();
    node.request_network_configuration(network).await.unwrap();
    let groups = subscriptions().await;
    assert!(!groups.iter().any(|group| group.mac == mac));
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn membership_and_shutdown_continue_while_wire_send_is_pending() {
    let directory = tempfile::tempdir().unwrap();
    let (tx, mut outgoing) = mpsc::unbounded_channel();
    let store = DirectoryStateStore::open(directory.path()).unwrap();
    let runtime = NodeRuntime::start(store, HeldEgress(tx), NodeOptions::default())
        .await
        .unwrap();
    let node = runtime.handle();
    let mut events = node.events();
    let network = 0x123456789a000001;

    timeout(Duration::from_secs(5), async {
        let packet = outgoing.recv().await.unwrap();
        assert!(!packet.payload.is_empty());
        assert_ne!(packet.remote.port(), 0);

        let mut port = node.frame_port(network).await.unwrap();
        let mut configuration = port.configuration();
        assert!(configuration.borrow().is_none());
        assert!(matches!(
            node.frame_port(network).await,
            Err(RuntimeError::PortInUse(id)) if id == network
        ));
        node.join(network).await.unwrap();
        configuration.changed().await.unwrap();
        assert_eq!(
            configuration.borrow_and_update().as_ref().unwrap().status,
            NetworkStatus::RequestingConfiguration,
        );
        assert!(matches!(
            port.send(frame()).await,
            Err(RuntimeError::Io(error)) if error.kind() == io::ErrorKind::PermissionDenied
        ));
        assert!(!node.is_online().await.unwrap());

        node.leave(network).await.unwrap();
        assert!(node.network(network).await.unwrap().is_none());
        assert!(configuration.borrow().is_none());
        assert!(port.receive().await.is_none());

        let new_port = node.frame_port(network).await.unwrap();
        node.join(network).await.unwrap();
        assert!(matches!(
            port.send(frame()).await,
            Err(RuntimeError::PortClosed(id)) if id == network
        ));
        assert!(matches!(
            port.multicast([0xff; 6], 0, false).await,
            Err(RuntimeError::PortClosed(id)) if id == network
        ));

        let sender = new_port.sender();
        drop(new_port);
        assert!(matches!(
            sender.send(frame()).await,
            Err(RuntimeError::PortClosed(id)) if id == network
        ));

        runtime.shutdown().await.unwrap();
        assert!(matches!(node.is_online().await, Err(RuntimeError::Closed)));
        while events.recv().await.is_ok() {}
        assert!(DirectoryStateStore::open(directory.path()).is_ok());
    })
    .await
    .expect("pending wire send kept the node from advancing or shutting down");
}
