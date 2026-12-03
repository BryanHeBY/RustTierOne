//! Verify packet authorization and MTU handling across the frame and IP queues.

use std::collections::BTreeSet;
use std::time::Duration;

use tokio::sync::broadcast;

use super::*;
use crate::runtime::{COMMAND_CAPACITY, Command};
use crate::{IpPort, ManagedDns, NodeId};

fn network_config(network: u64) -> NetworkConfig {
    NetworkConfig {
        id: network,
        mac: [2, 0, 0, 0, 0, 1],
        name: String::new(),
        status: NetworkStatus::Ok,
        public: false,
        mtu: 1500,
        dhcp: false,
        bridge: false,
        broadcast_enabled: false,
        port_error: 0,
        revision: 1,
        assigned_addresses: Vec::new(),
        routes: Vec::new(),
        multicast_subscriptions: Vec::new(),
        dns: ManagedDns {
            domain: String::new(),
            servers: Vec::new(),
        },
        authentication_url: String::new(),
        sso: None,
    }
}

#[tokio::test]
async fn frame_ports_discard_frames_when_authorization_changes() {
    let network = 0x123456789a000005;
    let config = network_config(network);
    let ports = PortRegistry::default();
    let mut port = ports.open(network, None, Arc::new(Notify::new())).unwrap();
    let denied = |status| matches!(status, Err(RuntimeError::Io(error)) if error.kind() == io::ErrorKind::PermissionDenied);
    assert!(denied(ports.validate_sender(
        network,
        &port.token,
        None,
        None,
    )));

    ports.update(config.clone());
    let old = port.token.authorization();
    assert!(
        ports
            .validate_sender(network, &port.token, old, None)
            .is_ok()
    );
    let mut updated = config.clone();
    updated.mtu = 1800;
    ports.update(updated.clone());
    assert_eq!(port.token.authorization(), old);

    let frame = |payload| EthernetFrame {
        source: [2, 0, 0, 0, 0, 2],
        destination: config.mac,
        ether_type: 0x800,
        vlan_id: 0,
        payload,
    };
    ports.deliver_frame(network, frame(b"before"));
    updated.status = NetworkStatus::AccessDenied;
    ports.update(updated);
    ports.deliver_frame(network, frame(b"denied"));
    assert_eq!(port.frames.receiver.len(), 1);
    assert!(denied(ports.validate_sender(
        network,
        &port.token,
        old,
        None,
    )));

    ports.update(config.clone());
    assert!(denied(ports.validate_sender(
        network,
        &port.token,
        old,
        None,
    )));
    assert!(
        ports
            .validate_sender(network, &port.token, port.token.authorization(), None,)
            .is_ok()
    );
    ports.deliver_frame(network, frame(b"after"));
    let received = tokio::time::timeout(
        Duration::from_secs(1),
        receive_authorized(&mut port.frames.receiver, &port.token),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(received.payload.payload, b"after");

    ports.deliver_frame(network, frame(b"before shutdown"));
    ports.close(config.id);
    assert!(
        receive_authorized(&mut port.frames.receiver, &port.token)
            .await
            .is_none()
    );
}

#[tokio::test]
async fn guarded_frames_expire_even_if_authorization_is_restored_before_delivery() {
    let network = 0x123456789a000007;
    let config = network_config(network);
    let ports = PortRegistry::default();
    let channels = ports
        .open(network, Some(config.clone()), Arc::new(Notify::new()))
        .unwrap();
    let (_memberships, memberships) = watch::channel(BTreeSet::from([network]));
    let (_, events) = broadcast::channel(1);
    let (commands, _requests) = mpsc::channel(1);
    let node = NodeHandle {
        id: NodeId(0x123456789a),
        memberships,
        commands,
        events: Arc::new(events),
    };
    let mut port = channels.bind(node.clone(), network);
    let mac = config.mac;
    let frame = |payload| EthernetFrame {
        source: [2, 0, 0, 0, 0, 2],
        destination: mac,
        ether_type: 0x800,
        vlan_id: 0,
        payload,
    };
    ports.deliver_frame(network, frame(b"queued before revocation"));
    let before = port.receive_guarded().await.unwrap();
    let wait = before.authorization_lost();
    tokio::pin!(wait);
    tokio::select! {
        biased;
        () = &mut wait => panic!("active frame expired"),
        () = std::future::ready(()) => {}
    }
    let mut denied = config.clone();
    denied.status = NetworkStatus::AccessDenied;
    ports.update(denied);
    assert!(!before.is_authorized());
    ports.update(config.clone());
    tokio::time::timeout(Duration::from_secs(1), &mut wait)
        .await
        .unwrap();
    assert!(!before.is_authorized());

    ports.deliver_frame(network, frame(b"queued after grant"));
    let after = port.receive_guarded().await.unwrap();
    let mut updated = config;
    updated.mtu -= 100;
    ports.update(updated.clone());
    assert!(after.is_authorized());
    assert_eq!(after.frame().payload, b"queued after grant");

    let waiting = after.authorization_lost();
    tokio::pin!(waiting);
    tokio::select! {
        biased;
        () = &mut waiting => panic!("active frame expired"),
        () = std::future::ready(()) => {}
    }
    drop(port);
    // The native owner has not had a chance to reap the closed host port.
    assert!(ports.0.borrow().contains_key(&network));
    assert!(!after.is_authorized());
    tokio::time::timeout(Duration::from_secs(1), &mut waiting)
        .await
        .unwrap();
    ports.0.borrow_mut().clear();
    let mut replacement = ports
        .open(network, Some(updated), Arc::new(Notify::new()))
        .unwrap()
        .bind(node, network);
    ports.deliver_frame(network, frame(b"new port"));
    let current = replacement.receive_guarded().await.unwrap();
    assert!(current.is_authorized());
    assert!(!after.is_authorized());

    // Closing the runtime drops the configuration publisher.
    ports.0.borrow_mut().clear();
    assert!(!current.is_authorized());
    assert!(replacement.receive_guarded().await.is_none());
}

#[tokio::test]
async fn ip_port_rechecks_packets_in_runtime_and_host_queues() {
    let network = 0x123456789a000006;
    let mut config = network_config(network);
    config.mtu = 1800;
    let ports = PortRegistry::default();
    let PortChannels {
        token,
        frames,
        configuration,
    } = ports
        .open(network, Some(config.clone()), Arc::new(Notify::new()))
        .unwrap();
    let (_, memberships) = watch::channel(BTreeSet::from([network]));
    let (_, events) = broadcast::channel(1);
    let (commands, mut requests) = mpsc::channel(COMMAND_CAPACITY);
    let responder = tokio::spawn(async move {
        while let Some(request) = requests.recv().await {
            let Command::Multicast(_, _, _, _, _, reply) = request else {
                panic!("unexpected request from the IP port");
            };
            let _ = reply.send(Ok(()));
        }
    });
    let node = NodeHandle {
        id: NodeId(0x123456789a),
        memberships,
        commands,
        events: Arc::new(events),
    };
    let mut port = IpPort::from_frame_port(FramePort {
        sender: FrameSender {
            node,
            network,
            token: token.clone(),
        },
        frames,
        configuration,
    });
    let deliver = |size: u16| {
        let mut packet = vec![0; usize::from(size)];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&size.to_be_bytes());
        packet[12..20].copy_from_slice(&[192, 0, 2, 1, 192, 0, 2, 2]);
        ports.deliver_frame(
            network,
            EthernetFrame {
                source: [2, 0, 0, 0, 0, 2],
                destination: config.mac,
                ether_type: 0x0800,
                vlan_id: 0,
                payload: &packet,
            },
        );
    };
    deliver(1800);
    deliver(64);
    let (large, small) = tokio::time::timeout(Duration::from_secs(1), async {
        (
            port.receive_guarded().await.unwrap(),
            port.receive_guarded().await.unwrap(),
        )
    })
    .await
    .unwrap();
    assert_eq!(large.packet().len(), 1800);
    assert!(large.is_deliverable());
    let waiting = large.invalidated();
    tokio::pin!(waiting);
    tokio::select! {
        biased;
        () = &mut waiting => panic!("packet already invalid"),
        () = std::future::ready(()) => {}
    }

    deliver(1800);
    deliver(64);
    // These two frames have been decoded, while the caller has not read them.
    tokio::time::timeout(Duration::from_secs(1), async {
        while ports.0.borrow()[&network].frames.capacity() != FRAME_QUEUE_CAPACITY {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let authorization = token.authorization();
    assert!(
        ports
            .validate_sender(network, &token, authorization, Some(1800))
            .is_ok()
    );
    config.mtu = 1280;
    ports.update(config.clone());
    tokio::time::timeout(Duration::from_secs(1), &mut waiting)
        .await
        .unwrap();
    assert!(!large.is_deliverable());
    assert!(small.is_deliverable());
    assert!(matches!(
        ports.validate_sender(network, &token, authorization, Some(1800)),
        Err(RuntimeError::Io(error)) if error.kind() == io::ErrorKind::InvalidData
    ));
    assert!(
        ports
            .validate_sender(network, &token, authorization, Some(64))
            .is_ok()
    );
    assert!(
        ports
            .validate_sender(network, &token, authorization, None)
            .is_ok()
    );
    let packet = tokio::time::timeout(Duration::from_secs(1), port.receive())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(packet.len(), 64);

    let mut denied = config.clone();
    denied.status = NetworkStatus::AccessDenied;
    ports.update(denied);
    ports.update(config.clone());
    assert!(!small.is_deliverable());

    // Wait for the adapter to consume the new authorization before delivery.
    port.set_local_addresses(None).await.unwrap();
    deliver(64);
    let fresh = tokio::time::timeout(Duration::from_secs(1), port.receive_guarded())
        .await
        .unwrap()
        .unwrap();
    assert!(fresh.is_deliverable());
    // Dropping the IP port must invalidate the packet synchronously.
    // Its adapter still owns the frame receiver until it is polled again.
    drop(port);
    assert!(!ports.0.borrow()[&network].frames.is_closed());
    assert!(!fresh.is_deliverable());
    tokio::time::timeout(Duration::from_secs(1), fresh.invalidated())
        .await
        .unwrap();
    let mut denied = config.clone();
    denied.status = NetworkStatus::AccessDenied;
    ports.update(denied);
    ports.update(config);
    assert!(!fresh.is_deliverable());
    assert!(token.authorization().is_none());
    tokio::time::timeout(Duration::from_secs(1), responder)
        .await
        .unwrap()
        .unwrap();
}
