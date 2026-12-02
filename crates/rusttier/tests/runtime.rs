use std::future::pending;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use rusttier::{
    DirectoryStateStore, IncomingPacket, NetworkStatus, NodeOptions, NodeRuntime, OutgoingPacket,
    OwnedFrame, PeerRole, RuntimeError, StateKey, StateStore, WireTransport,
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
