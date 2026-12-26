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
        peer_ip_cursor: Arc::default(),
        queues: ports.queues.clone(),
        tx_gate: Arc::new(crate::runtime::worker::TxGate::default()),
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
    // Simulate a blocked TAP and a coalesced shrink/restore notification.
    // Authorization alone stays valid, but the old large frame must expire.
    let large = vec![0; config.mtu as usize];
    ports.deliver_frame(network, frame(&large));
    let held = port.receive_guarded().await.unwrap();
    assert!(held.is_deliverable());
    let mut updated = config.clone();
    updated.mtu -= 100;
    ports.update(updated.clone());
    ports.update(config);
    assert!(held.is_authorized());
    assert!(!held.is_deliverable());
    tokio::time::timeout(Duration::from_secs(1), held.invalidated())
        .await
        .unwrap();
    assert!(after.is_deliverable());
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
    assert!(ports.bindings.borrow().contains_key(&network));
    assert!(!after.is_authorized());
    tokio::time::timeout(Duration::from_secs(1), &mut waiting)
        .await
        .unwrap();
    ports.bindings.borrow_mut().clear();
    let mut replacement = ports
        .open(network, Some(updated), Arc::new(Notify::new()))
        .unwrap()
        .bind(node, network);
    ports.deliver_frame(network, frame(b"new port"));
    let current = replacement.receive_guarded().await.unwrap();
    assert!(current.is_authorized());
    assert!(!after.is_authorized());

    // Closing the runtime drops the configuration publisher.
    ports.bindings.borrow_mut().clear();
    assert!(!current.is_authorized());
    assert!(replacement.receive_guarded().await.is_none());
}

fn test_ip_port(
    ports: &PortRegistry,
    config: &NetworkConfig,
) -> (IpPort, Arc<PortToken>, tokio::task::JoinHandle<()>) {
    let network = config.id;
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
        peer_ip_cursor: Arc::default(),
        queues: ports.queues.clone(),
        tx_gate: Arc::new(crate::runtime::worker::TxGate::default()),
        id: NodeId(0x123456789a),
        memberships,
        commands,
        events: Arc::new(events),
    };
    let port = IpPort::from_frame_port(FramePort {
        sender: FrameSender {
            node,
            network,
            token: token.clone(),
        },
        frames,
        configuration,
    });
    (port, token, responder)
}

#[tokio::test]
async fn replacing_a_tun_with_the_same_addresses_drops_both_internal_queues() {
    let network = 0x123456789a00000a;
    let mut config = network_config(network);
    config.assigned_addresses.push(crate::AddressPrefix {
        address: "192.0.2.2".parse().unwrap(),
        prefix_len: 24,
    });
    let ports = PortRegistry::default();
    let (mut port, token, responder) = test_ip_port(&ports, &config);
    let sender = port.sender();
    let deliver = |mark| {
        let mut packet = [0; 21];
        packet[0] = 0x45;
        packet[3] = 21;
        packet[12..20].copy_from_slice(&[192, 0, 2, 1, 192, 0, 2, 2]);
        packet[20] = mark;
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

    tokio::time::timeout(Duration::from_secs(2), async {
        let previous = token.authorization();
        deliver(1);
        let held = port.receive_guarded().await.unwrap();
        let invalidated = held.invalidated();
        tokio::pin!(invalidated);
        tokio::select! {
            biased;
            () = &mut invalidated => panic!("packet already invalid"),
            () = std::future::ready(()) => {}
        }
        // Leave one decoded packet waiting in the IP queue, then place
        // another in the frame queue without yielding to the adapter.
        deliver(2);
        while ports.bindings.borrow()[&network].frames.capacity() != FRAME_QUEUE_CAPACITY {
            tokio::task::yield_now().await;
        }
        deliver(3);
        sender.invalidate_queued_packets();
        assert!(!held.is_deliverable());
        assert!(
            ports
                .validate_sender(network, &token, previous, Some(21))
                .is_err()
        );
        assert!(token.authorization().is_some());
        deliver(4);
        invalidated.await;
        assert_eq!(port.receive_guarded().await.unwrap().packet()[20], 4);

        let mut denied = config.clone();
        denied.status = NetworkStatus::AccessDenied;
        ports.update(denied);
        sender.invalidate_queued_packets();
        assert!(token.authorization().is_none());
        drop(port);
        sender.invalidate_queued_packets();
        assert!(token.is_retired());
        responder.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ip_port_rechecks_packets_in_runtime_and_host_queues() {
    let network = 0x123456789a000006;
    let mut config = network_config(network);
    config.mtu = 1800;
    let ports = PortRegistry::default();
    let (mut port, token, responder) = test_ip_port(&ports, &config);
    // Holding all permits simulates one saturated overlay without copying
    // a packet. A released permit immediately makes capacity available.
    let sender = port.sender();
    let mut held = Vec::new();
    while let Ok(permit) = sender.try_reserve_enqueue() {
        held.push(permit);
    }
    assert!(!held.is_empty());
    assert!(
        matches!(sender.try_reserve_enqueue(), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
    );
    held.pop();
    assert!(sender.try_reserve_enqueue().is_ok());
    drop(held);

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
        while ports.bindings.borrow()[&network].frames.capacity() != FRAME_QUEUE_CAPACITY {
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

    config.mtu = 1800;
    ports.update(config.clone());
    assert!(!large.is_deliverable());
    assert!(small.is_deliverable());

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
    assert!(!ports.bindings.borrow()[&network].frames.is_closed());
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

#[tokio::test]
async fn retiring_a_port_interrupts_backpressure_without_draining_the_wire_queue() {
    let network = 0x123456789a000008;
    let ports = PortRegistry::default();
    let channels = ports
        .open(
            network,
            Some(network_config(network)),
            Arc::new(Notify::new()),
        )
        .unwrap();
    let (_, memberships) = watch::channel(BTreeSet::from([network]));
    let (_, events) = broadcast::channel(1);
    let (commands, _requests) = mpsc::channel(COMMAND_CAPACITY);
    let node = NodeHandle {
        peer_ip_cursor: Arc::default(),
        queues: ports.queues.clone(),
        tx_gate: Arc::new(crate::runtime::worker::TxGate::default()),
        id: NodeId(1),
        memberships,
        commands,
        events: Arc::new(events),
    };
    node.tx_gate.add(256);
    let waiting = node.wait_tx_ready(network, &channels.token);
    tokio::pin!(waiting);
    tokio::select! {
        biased;
        _ = &mut waiting => panic!("TX gate was not saturated"),
        () = std::future::ready(()) => {}
    }
    ports.close(network);
    for result in [
        tokio::time::timeout(Duration::from_secs(1), waiting)
            .await
            .unwrap(),
        node.wait_tx_ready(network, &channels.token).await,
    ] {
        assert!(matches!(result, Err(RuntimeError::PortClosed(id)) if id == network));
    }
    assert!(node.tx_gate.is_congested());
}

#[tokio::test]
async fn packet_queue_reports_saturation_revocation_and_closure_without_waiting() {
    let network = 0x123456789a000008;
    let config = network_config(network);
    let ports = PortRegistry::default();
    let channels = ports
        .open(network, Some(config.clone()), Arc::new(Notify::new()))
        .unwrap();
    let (_, memberships) = watch::channel(BTreeSet::from([network]));
    let (_, events) = broadcast::channel(1);
    let (commands, _requests) = mpsc::channel(COMMAND_CAPACITY);
    let node = NodeHandle {
        peer_ip_cursor: Arc::default(),
        queues: ports.queues.clone(),
        tx_gate: Arc::new(crate::runtime::worker::TxGate::default()),
        id: crate::NodeId(1),
        memberships,
        commands,
        events: Arc::new(events),
    };
    let mut port = crate::IpPort::from_frame_port(channels.bind(node, network));
    let sender = port.sender();
    // This executor cannot drain the queue until the test next yields.
    for _ in 0..256 {
        sender.try_enqueue_authorized(vec![0x45; 20], None).unwrap();
    }
    assert_eq!(
        sender
            .try_enqueue_authorized(vec![0x45; 20], None)
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    let mut denied = config;
    denied.status = NetworkStatus::AccessDenied;
    ports.update(denied);
    assert_eq!(
        sender
            .try_enqueue_authorized(vec![0x45; 20], None)
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    port.request_shutdown();
    assert_eq!(
        sender
            .try_enqueue_authorized(vec![0x45; 20], None)
            .unwrap_err()
            .kind(),
        io::ErrorKind::BrokenPipe
    );
}

#[tokio::test]
async fn host_owned_ip_port_only_answers_and_subscribes_for_installed_addresses() {
    use std::net::IpAddr;
    use std::sync::Mutex;

    use crate::{AddressPrefix, ManagedIpPlan, ip::test_neighbor_probe};

    let network = 0x123456789a000008;
    let mut config = network_config(network);
    let addresses: Vec<IpAddr> = ["10.23.0.2", "fd23::2", "8.8.4.2", "2606:4700::1234"]
        .into_iter()
        .map(|address| address.parse().unwrap())
        .collect();
    config.assigned_addresses = addresses
        .iter()
        .map(|&address| AddressPrefix {
            address,
            prefix_len: if address.is_ipv4() { 24 } else { 64 },
        })
        .collect();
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
    let (answers, mut responses) = mpsc::unbounded_channel();
    let groups = Arc::new(Mutex::new(BTreeSet::new()));
    let subscriptions = groups.clone();
    let responder = tokio::spawn(async move {
        while let Some(request) = requests.recv().await {
            match request {
                Command::Multicast(_, _, mac, adi, subscribe, reply) => {
                    if subscribe {
                        subscriptions.lock().unwrap().insert((mac, adi));
                    } else {
                        subscriptions.lock().unwrap().remove(&(mac, adi));
                    }
                    let _ = reply.send(Ok(()));
                }
                Command::Frame { frame, reply, .. } => {
                    answers.send(frame).unwrap();
                    if let Some(reply) = reply {
                        let _ = reply.send(Ok(()));
                    }
                }
                _ => panic!("unexpected request from the IP port"),
            }
        }
    });
    let node = NodeHandle {
        peer_ip_cursor: Arc::default(),
        queues: ports.queues.clone(),
        tx_gate: Arc::new(crate::runtime::worker::TxGate::default()),
        id: NodeId(0x123456789a),
        memberships,
        commands,
        events: Arc::new(events),
    };
    let port = IpPort::with_initial_addresses(
        FramePort {
            sender: FrameSender {
                node,
                network,
                token,
            },
            frames,
            configuration,
        },
        Some(Vec::new()),
    );
    let probe = |target| {
        let probe = test_neighbor_probe(target);
        ports.deliver_frame(
            network,
            EthernetFrame {
                source: probe.source,
                destination: probe.destination,
                ether_type: probe.ether_type,
                vlan_id: 0,
                payload: &probe.payload,
            },
        );
    };
    let assert_quiet = |mut responses: mpsc::UnboundedReceiver<OwnedFrame>| async move {
        assert!(
            tokio::time::timeout(Duration::from_millis(60), responses.recv())
                .await
                .is_err()
        );
        responses
    };
    for &target in &addresses {
        probe(target);
    }
    responses = assert_quiet(responses).await;

    let plan = ManagedIpPlan::from_config(&config, false).unwrap();
    port.set_local_addresses(Some(plan.neighbor_addresses()))
        .await
        .unwrap();
    let private_groups = [([0xff; 6], 0x0a170002), ([0x33, 0x33, 0xff, 0, 0, 2], 0)];
    let filtered_groups = [
        ([0xff; 6], 0x08080402),
        ([0x33, 0x33, 0xff, 0, 0x12, 0x34], 0),
    ];
    {
        let subscribed = groups.lock().unwrap();
        assert!(
            private_groups
                .iter()
                .all(|group| subscribed.contains(group))
        );
        assert!(
            filtered_groups
                .iter()
                .all(|group| !subscribed.contains(group))
        );
    }
    for &target in &addresses {
        probe(target);
    }
    for (ether_type, target_offset, expected) in [
        (0x0806, 14, &[10, 23, 0, 2][..]),
        (
            0x86dd,
            48,
            &"fd23::2".parse::<std::net::Ipv6Addr>().unwrap().octets()[..],
        ),
    ] {
        let response = tokio::time::timeout(Duration::from_secs(1), responses.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.ether_type, ether_type);
        assert_eq!(
            &response.payload[target_offset..target_offset + expected.len()],
            expected
        );
    }
    responses = assert_quiet(responses).await;

    let mut denied = config.clone();
    denied.status = NetworkStatus::AccessDenied;
    ports.update(denied);
    port.set_local_addresses(Some(Vec::new())).await.unwrap();
    assert!(groups.lock().unwrap().is_empty());
    ports.update(config);
    for target in addresses {
        probe(target);
    }
    let _ = assert_quiet(responses).await;
    assert!(
        groups
            .lock()
            .unwrap()
            .iter()
            .all(|group| !private_groups.contains(group) && !filtered_groups.contains(group))
    );
    port.shutdown().await.unwrap();
    responder.await.unwrap();
}

#[test]
fn port_queue_counts_rejections_only_after_authorization() {
    let network = 0x123456789a000007;
    let ports = PortRegistry::default();
    let mut config = network_config(network);
    let mut channels = ports
        .open(network, Some(config.clone()), Arc::new(Notify::new()))
        .unwrap();
    let frame = EthernetFrame {
        source: [2, 0, 0, 0, 0, 2],
        destination: config.mac,
        ether_type: 0x800,
        vlan_id: 0,
        payload: b"frame",
    };
    for _ in 0..=FRAME_QUEUE_CAPACITY {
        ports.deliver_frame(network, frame);
    }
    assert_eq!(ports.queues.rx_full(), 1);
    // Closing the receiver and retiring the port are distinct: dropping
    // FrameQueue also retires authorization and must not count as pressure.
    channels.frames.receiver.close();
    ports.deliver_frame(network, frame);
    assert_eq!(ports.queues.rx_closed(), 1);
    config.status = NetworkStatus::AccessDenied;
    ports.update(config);
    ports.deliver_frame(network, frame);
    assert_eq!(ports.queues.rx_closed(), 1);
}
