//! Exercise the Rust runtime against a separate native ZeroTier node.

use std::ffi::{CStr, c_int, c_uint, c_void};
use std::mem::MaybeUninit;
use std::ptr;
use std::slice;
use std::time::Duration;

use rusttier_sys as ffi;
use tokio::sync::Mutex;

use super::worker::unix_ms;
use super::*;
use crate::{
    DirectoryStateStore, Identity, IncomingPacket, MoonRoot, StateKey, WorldSigningKey, WorldType,
    net, sign_world,
};
use crate::{NetworkStatus, OutgoingPacket};

struct TestWire {
    peer: SocketAddr,
    outbound: mpsc::Sender<Vec<u8>>,
    inbound: Mutex<mpsc::Receiver<Vec<u8>>>,
}

impl WireTransport for TestWire {
    async fn receive(&self, buffer: &mut [u8]) -> io::Result<IncomingPacket> {
        let datagram = self.inbound.lock().await.recv().await;
        let Some(bytes) = datagram else {
            // UDP has no EOF when a peer's socket closes.
            return std::future::pending().await;
        };
        buffer[..bytes.len()].copy_from_slice(&bytes);
        Ok(IncomingPacket {
            socket: 0,
            remote: self.peer,
            length: bytes.len(),
        })
    }

    async fn send(&self, packet: OutgoingPacket) -> io::Result<()> {
        if packet.remote == self.peer {
            self.outbound
                .send(packet.payload)
                .await
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
        }
        Ok(())
    }
}

struct NativeHost {
    rust_endpoint: SocketAddr,
    outbound: mpsc::Sender<Vec<u8>>,
    received: Vec<(u64, u64, Vec<u8>)>,
    moon: Option<(u64, Vec<u8>)>,
}

#[cfg(feature = "peer-display-names")]
#[tokio::test]
async fn reports_an_authenticated_name_and_prefers_local_aliases() {
    use crate::{PeerDisplayNameConfig, PeerNameSource};
    use std::collections::BTreeMap;

    let root_directory = tempfile::tempdir().unwrap();
    let client_directory = tempfile::tempdir().unwrap();
    let root_address = "10.20.2.2:9993".parse().unwrap();
    let client_address = "10.20.2.3:9993".parse().unwrap();
    let (to_root, root_rx) = mpsc::channel(16);
    let (to_client, client_rx) = mpsc::channel(16);

    let root = NodeRuntime::start(
        DirectoryStateStore::open(root_directory.path()).unwrap(),
        TestWire {
            peer: client_address,
            outbound: to_client,
            inbound: Mutex::new(root_rx),
        },
        NodeOptions::default(),
    )
    .await
    .unwrap();
    let client = NodeRuntime::start(
        DirectoryStateStore::open(client_directory.path()).unwrap(),
        TestWire {
            peer: root_address,
            outbound: to_root,
            inbound: Mutex::new(client_rx),
        },
        NodeOptions::default(),
    )
    .await
    .unwrap();
    let (root_node, client_node) = (root.handle(), client.handle());
    let id = root_node.id();
    let world = id.as_u64() ^ (1 << 45);
    let signer = WorldSigningKey::generate().unwrap();
    let moon = sign_world(
        WorldType::Moon,
        world,
        1,
        &signer,
        signer.public_key(),
        &[MoonRoot {
            public_identity: root_node.status().await.unwrap().public_identity,
            stable_endpoints: vec![root_address],
        }],
    )
    .unwrap();
    root_node
        .set_display_name(Some("家里 NAS".into()))
        .await
        .unwrap();
    for node in [&root_node, &client_node] {
        node.install_moon(world, moon.clone()).await.unwrap();
        node.orbit(world, None).await.unwrap();
    }

    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            if client_node
                .peer(id.as_u64())
                .await
                .unwrap()
                .is_some_and(|peer| {
                    peer.paths
                        .iter()
                        .any(|path| path.preferred && !path.expired)
                })
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        loop {
            if let Some(name) = client_node
                .peer_display_names(vec![id])
                .await
                .unwrap()
                .get(&id.as_u64())
            {
                assert_eq!(name.name, "家里 NAS");
                assert_eq!(name.source, PeerNameSource::PeerReported);
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();

    let other = Identity::generate(None).unwrap().address();
    let aliases = BTreeMap::from([
        (id.as_u64(), "机房".into()),
        (other.as_u64(), "机房".into()),
    ]);
    client_node
        .configure_peer_display_names(PeerDisplayNameConfig::new(None, aliases).unwrap())
        .await
        .unwrap();
    let names = client_node
        .peer_display_names(vec![other, id])
        .await
        .unwrap();
    assert_eq!(names.len(), 2);
    for name in names.values() {
        assert_eq!(name.name, "机房");
        assert_eq!(name.source, PeerNameSource::LocalAlias);
    }
    client_node.set_peer_alias(id.as_u64(), None).await.unwrap();
    let configured = client_node.peer_name_settings().await.unwrap();
    assert!(!configured.aliases().contains_key(&id.as_u64()));
    assert_eq!(
        configured
            .aliases()
            .get(&other.as_u64())
            .map(String::as_str),
        Some("机房")
    );
    let names = client_node.peer_display_names(vec![id]).await.unwrap();
    assert_eq!(names[&id.as_u64()].source, PeerNameSource::PeerReported);
    client.shutdown().await.unwrap();
    root.shutdown().await.unwrap();
}

unsafe extern "C" fn send_wire(
    _: *mut ffi::ZT_Node,
    user: *mut c_void,
    _: *mut c_void,
    _: i64,
    remote: *const ffi::sockaddr_storage,
    data: *const c_void,
    length: c_uint,
    _: c_uint,
) -> c_int {
    // SAFETY: The native node supplies the live context and packet for this callback.
    let (host, remote) = unsafe { (&*user.cast::<NativeHost>(), &*remote) };
    if net::from_native(remote) == Some(host.rust_endpoint) {
        let payload = unsafe { slice::from_raw_parts(data.cast::<u8>(), length as usize) };
        return if host.outbound.try_send(payload.to_vec()).is_ok() {
            0
        } else {
            -1
        };
    }
    0
}

unsafe extern "C" fn receive_event(
    _: *mut ffi::ZT_Node,
    user: *mut c_void,
    _: *mut c_void,
    event: ffi::ZT_Event,
    metadata: *const c_void,
) {
    if event == ffi::ZT_EVENT_USER_MESSAGE {
        // SAFETY: The legacy C event exposes a ZT_UserMessage with the specified number of bytes.
        let (host, message) = unsafe {
            (
                &mut *user.cast::<NativeHost>(),
                &*metadata.cast::<ffi::ZT_UserMessage>(),
            )
        };
        let payload = if message.length == 0 {
            Vec::new()
        } else {
            unsafe { slice::from_raw_parts(message.data.cast::<u8>(), message.length as usize) }
                .to_vec()
        };
        host.received
            .push((message.origin, message.typeId, payload));
    }
}

struct NativePeer {
    raw: *mut ffi::ZT_Node,
    host: Box<NativeHost>,
}

impl NativePeer {
    fn start(rust_endpoint: SocketAddr, outbound: mpsc::Sender<Vec<u8>>) -> Self {
        let mut host = Box::new(NativeHost {
            rust_endpoint,
            outbound,
            received: Vec::new(),
            moon: None,
        });
        let callbacks = ffi::ZT_Node_Callbacks {
            version: 0,
            stateGetFunction: Some(load_native_state),
            statePutFunction: Some(discard_state),
            wirePacketSendFunction: Some(send_wire),
            virtualNetworkFrameFunction: None,
            virtualNetworkConfigFunction: None,
            eventCallback: Some(receive_event),
            pathCheckFunction: None,
            pathLookupFunction: None,
        };
        let config = ffi::ZT_Node_Config {
            enableEncryptedHello: 0,
            lowBandwidthMode: 0,
        };
        let mut raw = ptr::null_mut();
        // SAFETY: The node copies its configuration and the boxed context remains live through deletion.
        let result = unsafe {
            ffi::ZT_Node_new(
                &mut raw,
                &config,
                ptr::from_mut(host.as_mut()).cast(),
                ptr::null_mut(),
                &callbacks,
                unix_ms().unwrap(),
            )
        };
        assert_eq!(result, ffi::ZT_RESULT_OK);
        assert!(!raw.is_null());
        Self { raw, host }
    }

    fn root(&self, endpoint: SocketAddr) -> (u64, MoonRoot) {
        let mut status = MaybeUninit::zeroed();
        // SAFETY: A live native node fills status, whose public identity is a borrowed C string.
        let (address, public_identity) = unsafe {
            ffi::ZT_Node_status(self.raw, status.as_mut_ptr());
            let status = status.assume_init();
            (
                status.address,
                CStr::from_ptr(status.publicIdentity)
                    .to_str()
                    .unwrap()
                    .to_owned(),
            )
        };
        (
            address,
            MoonRoot {
                public_identity,
                stable_endpoints: vec![endpoint],
            },
        )
    }

    fn orbit(&mut self, world: u64, definition: Vec<u8>) {
        self.host.moon = Some((world, definition));
        // SAFETY: The test owns the native node and its state callback context.
        let result = unsafe { ffi::ZT_Node_orbit(self.raw, ptr::null_mut(), world, 0) };
        assert_eq!(result, ffi::ZT_RESULT_OK);
    }

    async fn run(&mut self, mut inbound: mpsc::Receiver<Vec<u8>>) {
        let remote = net::to_native(self.host.rust_endpoint);
        let mut clock = tokio::time::interval(Duration::from_millis(50));
        let mut deadline = 0;
        loop {
            let result = tokio::select! {
                _ = clock.tick() => {
                    // SAFETY: The test runs operations sequentially on the raw node's owner thread.
                    unsafe { ffi::ZT_Node_processBackgroundTasks(self.raw, ptr::null_mut(), unix_ms().unwrap(), &mut deadline) }
                }
                message = inbound.recv() => {
                    let Some(message) = message else { return };
                    // SAFETY: The address and packet remain readable throughout the synchronous C call.
                    unsafe { ffi::ZT_Node_processWirePacket(self.raw, ptr::null_mut(), unix_ms().unwrap(), 0,
                        &remote, message.as_ptr().cast(), message.len() as c_uint, &mut deadline) }
                }
            };
            assert!(matches!(
                result,
                ffi::ZT_RESULT_OK | ffi::ZT_RESULT_OK_IGNORED
            ));
            for (origin, type_id, payload) in self.host.received.drain(..) {
                // SAFETY: This native send is outside the receive callback and owns the copied bytes.
                let result = unsafe {
                    ffi::ZT_Node_sendUserMessage(
                        self.raw,
                        ptr::null_mut(),
                        origin,
                        type_id + 1,
                        payload.as_ptr().cast(),
                        payload.len() as c_uint,
                    )
                };
                assert_ne!(result, 0);
            }
        }
    }
}

impl Drop for NativePeer {
    fn drop(&mut self) {
        // SAFETY: The node is exclusively owned and its boxed host is still live.
        unsafe { ffi::ZT_Node_delete(self.raw) };
    }
}

unsafe extern "C" fn load_native_state(
    _: *mut ffi::ZT_Node,
    user: *mut c_void,
    _: *mut c_void,
    kind: ffi::ZT_StateObjectType,
    id: *const u64,
    output: *mut c_void,
    limit: c_uint,
) -> c_int {
    if kind != ffi::ZT_STATE_OBJECT_MOON {
        return -1;
    }
    // SAFETY: The test's context and the core's state key live for this callback.
    let host = unsafe { &*user.cast::<NativeHost>() };
    let Some((world, bytes)) = &host.moon else {
        return -1;
    };
    if *world != unsafe { *id } || bytes.len() > limit as usize {
        return -1;
    }
    // SAFETY: The output holds `limit` bytes and does not alias the host's buffer.
    unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), output.cast(), bytes.len()) };
    bytes.len() as c_int
}

unsafe extern "C" fn discard_state(
    _: *mut ffi::ZT_Node,
    _: *mut c_void,
    _: *mut c_void,
    _: ffi::ZT_StateObjectType,
    _: *const u64,
    _: *const c_void,
    _: c_int,
) {
}

#[tokio::test]
async fn exchanges_user_messages_with_the_native_client_without_joining_a_network() {
    let rust_endpoint = "10.20.0.1:9993".parse().unwrap();
    let native_endpoint = "10.20.0.2:9993".parse().unwrap();
    let (to_native, native_inbound) = mpsc::channel(64);
    let (to_rust, rust_inbound) = mpsc::channel(64);
    let mut peer = NativePeer::start(rust_endpoint, to_rust);
    let (peer_id, root) = peer.root(native_endpoint);
    let dir = tempfile::tempdir().unwrap();
    let store = DirectoryStateStore::open(dir.path()).unwrap();
    let signer = WorldSigningKey::generate().unwrap();
    let next = WorldSigningKey::generate().unwrap();
    let timestamp = unix_ms().unwrap() as u64;
    let roots = [root];
    let moon = sign_world(
        WorldType::Moon,
        peer_id,
        timestamp,
        &signer,
        next.public_key(),
        &roots,
    )
    .unwrap();
    let updated = sign_world(
        WorldType::Moon,
        peer_id,
        timestamp + 1,
        &next,
        next.public_key(),
        &roots,
    )
    .unwrap();
    peer.orbit(peer_id, updated.clone());
    let transport = TestWire {
        peer: native_endpoint,
        outbound: to_native,
        inbound: Mutex::new(rust_inbound),
    };
    #[cfg(feature = "moon-endpoints")]
    let (transport, _streams) = crate::MoonTcpTransport::new(transport);
    let runtime = NodeRuntime::start(store, transport, NodeOptions::default())
        .await
        .unwrap();
    let node = runtime.handle();
    node.install_moon(peer_id, moon.clone()).await.unwrap();
    node.orbit(peer_id, None).await.unwrap();
    let mut events = node.events();
    let exchange = async {
        loop {
            if node.peers().await.unwrap().iter().any(|peer| {
                peer.id.as_u64() == peer_id && peer.paths.iter().any(|path| path.preferred)
            }) && node.moons().await.unwrap()[0].timestamp == timestamp + 1
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        node.install_moon(peer_id, moon).await.unwrap();
        let cache = dir
            .path()
            .join("moons.d")
            .join(format!("{peer_id:016x}.moon"));
        assert_eq!(std::fs::read(cache).unwrap(), updated);
        for id in [0, 0x00ff_0000_0001, peer_id | (1 << 40), node.id().as_u64()] {
            assert!(matches!(
                node.send_user_message(id, 1, vec![]).await,
                Err(RuntimeError::Node(Error::Core(
                    ffi::ZT_RESULT_ERROR_BAD_PARAMETER
                )))
            ));
        }
        assert!(matches!(
            node.send_user_message(peer_id, 1, vec![0; 64 * 1024]).await,
            Err(RuntimeError::Node(Error::Core(
                ffi::ZT_RESULT_ERROR_BAD_PARAMETER
            )))
        ));
        for (message_type, bytes) in [
            (0x7654_3210_fe00_0000, vec![0, 0xff, 0x80, 0x42, 0]),
            (4, Vec::new()),
        ] {
            node.send_user_message(peer_id, message_type, bytes.clone())
                .await
                .unwrap();
            loop {
                if let RuntimeEvent::UserMessage {
                    origin,
                    type_id,
                    payload,
                } = events.recv().await.unwrap()
                {
                    assert_eq!(origin.as_u64(), peer_id);
                    assert_eq!(type_id, message_type + 1);
                    assert_eq!(payload, bytes);
                    break;
                }
            }
        }
        assert!(node.memberships().borrow().is_empty());
    };
    tokio::time::timeout(Duration::from_secs(15), async {
        tokio::select! {
            _ = peer.run(native_inbound) => panic!("native peer lost its packet source"),
            () = exchange => {},
        }
    })
    .await
    .expect("the two clients failed to exchange application messages");
    runtime.shutdown().await.unwrap();
}

#[cfg(feature = "moon-endpoints")]
#[tokio::test]
async fn probes_changed_moon_address_without_resigning_the_definition() {
    use crate::ResolvedMoonEndpoint;

    let rust_endpoint = "10.20.1.1:9993".parse().unwrap();
    let previous = "10.20.1.2:9993".parse().unwrap();
    let new = "10.20.1.3:19993".parse().unwrap();
    let (to_native, native_inbound) = mpsc::channel(16);
    let (to_rust, rust_inbound) = mpsc::channel(16);
    let mut peer = NativePeer::start(rust_endpoint, to_rust);
    let (root, definition) = peer.root(previous);
    let world = root ^ (1 << 45);
    let signer = WorldSigningKey::generate().unwrap();
    let signed = sign_world(
        WorldType::Moon,
        world,
        1,
        &signer,
        signer.public_key(),
        &[definition],
    )
    .unwrap();
    peer.orbit(world, signed.clone());

    let directory = tempfile::tempdir().unwrap();
    let runtime = NodeRuntime::start(
        DirectoryStateStore::open(directory.path()).unwrap(),
        TestWire {
            peer: new,
            outbound: to_native,
            inbound: Mutex::new(rust_inbound),
        },
        NodeOptions::default(),
    )
    .await
    .unwrap();
    let node = runtime.handle();
    node.install_moon(world, signed).await.unwrap();
    node.orbit(world, None).await.unwrap();
    let updated = ResolvedMoonEndpoint::udp(world, root, new);
    node.replace_moon_endpoints(vec![updated]).await.unwrap();
    node.probe_moon_endpoint(updated).await.unwrap();

    let verify = async {
        loop {
            if node.peer(root).await.unwrap().is_some_and(|peer| {
                peer.paths
                    .iter()
                    .any(|path| path.remote == new && !path.expired)
            }) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let moon = node.moons().await.unwrap().pop().unwrap();
        assert_eq!(moon.roots[0].stable_endpoints, [previous]);
    };
    tokio::select! {
        result = tokio::time::timeout(Duration::from_secs(5), verify) => result.unwrap(),
        _ = peer.run(native_inbound) => panic!("native node stopped"),
    }
    runtime.shutdown().await.unwrap();
}

#[cfg(feature = "moon-endpoints")]
#[test]
fn preferred_moon_udp_port_fails_over_and_recovers_after_authenticated_hello() {
    use crate::{EthernetFrame, Host, ResolvedMoonEndpoint, WirePacket};
    use std::{cell::RefCell, rc::Rc};

    type Datagrams = Rc<RefCell<Vec<(SocketAddr, Vec<u8>)>>>;

    struct TestHost(Datagrams, Rc<RefCell<Vec<Vec<u8>>>>);

    impl Host for TestHost {
        fn send_wire(&mut self, packet: WirePacket<'_>) -> io::Result<()> {
            self.0
                .borrow_mut()
                .push((packet.remote, packet.payload.to_vec()));
            Ok(())
        }

        fn deliver_frame(&mut self, _: u64, _: EthernetFrame<'_>) {}

        fn configure_port(&mut self, _: crate::PortOperation, _: NetworkConfig) -> io::Result<()> {
            Ok(())
        }

        fn on_user_message(&mut self, message: crate::UserMessage<'_>) {
            self.1.borrow_mut().push(message.payload.to_vec());
        }
    }

    let start = unix_ms().unwrap();
    let client_addr = "10.20.3.1:9993".parse().unwrap();
    let fallback_addr = "10.20.3.2:9993".parse().unwrap();
    let preferred_addr = "10.20.3.2:19993".parse().unwrap();
    let client_dir = tempfile::tempdir().unwrap();
    let root_dir = tempfile::tempdir().unwrap();
    let root_packets = Datagrams::default();
    let root_messages = Rc::new(RefCell::new(Vec::new()));
    let client_packets = Datagrams::default();
    let mut root = crate::Node::with_host(
        DirectoryStateStore::open(root_dir.path()).unwrap(),
        TestHost(root_packets.clone(), root_messages.clone()),
        NodeOptions::default(),
        start,
    )
    .unwrap();
    let mut client = crate::Node::with_host(
        DirectoryStateStore::open(client_dir.path()).unwrap(),
        TestHost(client_packets.clone(), Rc::default()),
        NodeOptions::default(),
        start,
    )
    .unwrap();
    let root_id = root.id().as_u64();
    let world = root_id ^ (1 << 45);
    let signer = WorldSigningKey::generate().unwrap();
    let signed = sign_world(
        WorldType::Moon,
        world,
        1,
        &signer,
        signer.public_key(),
        &[MoonRoot {
            public_identity: root.status().public_identity,
            stable_endpoints: vec![fallback_addr],
        }],
    )
    .unwrap();
    for node in [&mut root, &mut client] {
        node.install_moon(world, &signed).unwrap();
        node.orbit(world, None).unwrap();
    }
    let fallback = ResolvedMoonEndpoint::udp(world, root_id, fallback_addr);
    let preferred = ResolvedMoonEndpoint::udp(world, root_id, preferred_addr).with_preference(true);
    client
        .replace_moon_endpoints(&[fallback, preferred])
        .unwrap();

    let mut exchange_hello =
        |client: &mut crate::Node<DirectoryStateStore>, candidate: ResolvedMoonEndpoint, now| {
            client.background_tasks(now).unwrap();
            client_packets.borrow_mut().clear();
            client.probe_moon_endpoint(candidate).unwrap();
            let request = std::mem::take(&mut *client_packets.borrow_mut());
            assert!(
                request
                    .iter()
                    .any(|(remote, _)| *remote == candidate.address)
            );
            let mut deadline = now;
            for (remote, datagram) in request {
                if remote == candidate.address {
                    root.receive_wire(now, 1, client_addr, &datagram, &mut deadline)
                        .unwrap();
                }
            }
            let response = std::mem::take(&mut *root_packets.borrow_mut());
            assert!(response.iter().any(|(remote, _)| *remote == client_addr));
            for (remote, datagram) in response {
                if remote == client_addr {
                    client
                        .receive_wire(now, 1, candidate.address, &datagram, &mut deadline)
                        .unwrap();
                }
            }
        };
    let chosen = |client: &crate::Node<DirectoryStateStore>| {
        client
            .peer(root_id)
            .unwrap()
            .unwrap()
            .paths
            .into_iter()
            .find(|path| path.preferred)
            .map(|path| path.remote)
    };
    exchange_hello(&mut client, fallback, start + 5);
    assert_eq!(chosen(&client), Some(fallback_addr));
    exchange_hello(&mut client, preferred, start + 10);
    assert_eq!(chosen(&client), Some(preferred_addr));
    exchange_hello(&mut client, fallback, start + 15_010);
    assert_eq!(chosen(&client), Some(fallback_addr));
    exchange_hello(&mut client, preferred, start + 15_020);
    assert_eq!(chosen(&client), Some(preferred_addr));
    client
        .replace_moon_endpoints(&[
            fallback.with_preference(true),
            preferred.with_preference(false),
        ])
        .unwrap();
    assert_eq!(chosen(&client), Some(fallback_addr));
    client
        .replace_moon_endpoints(&[fallback, preferred.with_preference(false)])
        .unwrap();
    client.background_tasks(start + 30_020).unwrap();
    let remote = chosen(&client).unwrap();

    #[cfg(feature = "peer-speed-test")]
    {
        client
            .set_physical_path(
                crate::AddressPrefix {
                    address: remote.ip(),
                    prefix_len: 32,
                },
                Some(crate::PhysicalPathConfig {
                    trusted_path_id: 77,
                    mtu: 0,
                }),
            )
            .unwrap();
        client_packets.borrow_mut().clear();
        client
            .send_user_message(root_id, crate::peer_speed_test::TYPE_ID, b"speed")
            .unwrap();
        let (_, packet) = client_packets.borrow_mut().pop().unwrap();
        let now = start + 30_021;
        let mut deadline = now;
        root.receive_wire(now, 1, client_addr, &packet, &mut deadline)
            .unwrap();
        assert_eq!(*root_messages.borrow(), [b"speed".to_vec()]);
    }
    #[cfg(not(feature = "peer-speed-test"))]
    let _ = remote;
}

#[cfg(all(feature = "moon-endpoints", feature = "peer-speed-test"))]
#[test]
fn direct_moon_speed_test_only_uses_authenticated_exact_routes() {
    use crate::{
        DirectUserMessage, DirectUserMessagePath, EthernetFrame, Host, ResolvedMoonEndpoint,
        WirePacket,
    };
    use std::{cell::RefCell, rc::Rc};

    #[derive(Default)]
    struct State {
        normal: Vec<(std::net::SocketAddr, Vec<u8>)>,
        sent: Vec<OutgoingPacket>,
        received: Vec<(DirectUserMessagePath, Vec<u8>)>,
    }

    struct DirectHost(Rc<RefCell<State>>);

    impl Host for DirectHost {
        fn send_wire(&mut self, packet: WirePacket<'_>) -> io::Result<()> {
            self.0
                .borrow_mut()
                .normal
                .push((packet.remote, packet.payload.to_vec()));
            Ok(())
        }

        fn send_direct_wire(&mut self, packet: WirePacket<'_>) -> io::Result<()> {
            self.0.borrow_mut().sent.push(OutgoingPacket {
                socket: packet.socket,
                remote: packet.remote,
                ttl: packet.ttl,
                payload: packet.payload.to_vec(),
            });
            Ok(())
        }

        fn on_direct_user_message(&mut self, message: DirectUserMessage<'_>) {
            self.0
                .borrow_mut()
                .received
                .push((message.path, message.payload.to_vec()));
        }

        fn deliver_frame(&mut self, _: u64, _: EthernetFrame<'_>) {}

        fn configure_port(&mut self, _: crate::PortOperation, _: NetworkConfig) -> io::Result<()> {
            Ok(())
        }
    }

    let now = unix_ms().unwrap();
    let mut deadline = now;
    let client_address = "10.30.1.1:9993".parse().unwrap();
    let root_address = "10.30.1.2:19993".parse().unwrap();
    let directory = tempfile::tempdir().unwrap();
    let new_node = |name| {
        let host = Rc::new(RefCell::new(State::default()));
        let node = crate::Node::with_host(
            DirectoryStateStore::open(directory.path().join(name)).unwrap(),
            DirectHost(host.clone()),
            NodeOptions::default(),
            now,
        )
        .unwrap();
        (node, host)
    };
    let (mut client, client_host) = new_node("client");
    let (mut root, root_host) = new_node("root");
    let world = root.id().as_u64() ^ (1 << 45);
    let signer = WorldSigningKey::generate().unwrap();
    let signed = sign_world(
        WorldType::Moon,
        world,
        1,
        &signer,
        signer.public_key(),
        &[
            MoonRoot {
                public_identity: client.status().public_identity,
                stable_endpoints: vec![client_address],
            },
            MoonRoot {
                public_identity: root.status().public_identity,
                stable_endpoints: vec![root_address],
            },
        ],
    )
    .unwrap();
    for node in [&mut client, &mut root] {
        node.install_moon(world, &signed).unwrap();
        node.orbit(world, None).unwrap();
    }

    let unobserved = DirectUserMessagePath {
        origin: client.id(),
        socket: 23,
        remote: client_address,
    };
    assert!(!root.reply_moon_speed_message(unobserved, b"reply").unwrap());
    let normal = client_host.borrow().normal.len();
    let target = ResolvedMoonEndpoint::udp(world, root.id().as_u64(), root_address);
    let wrong_world = ResolvedMoonEndpoint::udp(world + 1, root.id().as_u64(), root_address);
    assert!(
        !client
            .send_moon_speed_message(wrong_world, None, b"speed")
            .unwrap()
    );
    assert!(
        client
            .send_moon_speed_message(target, None, b"speed")
            .unwrap()
    );
    assert_eq!(client_host.borrow().normal.len(), normal);
    let outbound = client_host.borrow_mut().sent.pop().unwrap();
    assert_eq!((outbound.socket, outbound.remote), (-1, root_address));
    root.receive_wire(
        now + 1,
        23,
        client_address,
        &outbound.payload,
        &mut deadline,
    )
    .unwrap();
    let (observed, data) = root_host.borrow_mut().received.pop().unwrap();
    assert_eq!(observed, unobserved);
    assert_eq!(data, b"speed");
    assert!(
        root.peer(client.id().as_u64())
            .unwrap()
            .unwrap()
            .paths
            .is_empty()
    );

    let wrong_socket = DirectUserMessagePath {
        socket: 22,
        ..observed
    };
    assert!(
        !root
            .reply_moon_speed_message(wrong_socket, b"reply")
            .unwrap()
    );
    assert!(root.reply_moon_speed_message(observed, b"reply").unwrap());
    let outbound = root_host.borrow_mut().sent.pop().unwrap();
    assert_eq!((outbound.socket, outbound.remote), (23, client_address));
    client
        .receive_wire(now + 2, 9, root_address, &outbound.payload, &mut deadline)
        .unwrap();
    let (observed_root, data) = client_host.borrow_mut().received.pop().unwrap();
    assert_eq!(
        observed_root,
        DirectUserMessagePath {
            origin: root.id(),
            socket: 9,
            remote: root_address
        }
    );
    assert_eq!(data, b"reply");
    assert!(
        client
            .send_moon_speed_message(target, Some(observed_root.socket), b"pinned")
            .unwrap()
    );
    assert_eq!(client_host.borrow_mut().sent.pop().unwrap().socket, 9);

    let diagnostic = ResolvedMoonEndpoint::udp_on_socket(
        world,
        root.id().as_u64(),
        root_address,
        observed_root.socket,
    )
    .unwrap();
    assert!(
        !client
            .send_moon_speed_message(diagnostic, Some(10), b"wrong")
            .unwrap()
    );
    assert!(client_host.borrow().sent.is_empty());
    for socket in [None, Some(9)] {
        assert!(
            client
                .send_moon_speed_message(diagnostic, socket, b"pinned")
                .unwrap()
        );
        let packet = client_host.borrow_mut().sent.pop().unwrap();
        assert_eq!((packet.socket, packet.remote), (9, root_address));
    }

    // Two simultaneous probes of the same root and remote must not consume
    // each other's authenticated HELLO replies, even on a usable local socket.
    let other =
        ResolvedMoonEndpoint::udp_on_socket(world, root.id().as_u64(), root_address, 10).unwrap();
    let first = client.start_moon_diagnostic(diagnostic).unwrap().unwrap();
    let second = client.start_moon_diagnostic(other).unwrap().unwrap();
    assert_ne!(first, second);
    assert_eq!(client_host.borrow().normal.len(), normal);
    let probes = std::mem::take(&mut client_host.borrow_mut().sent);
    assert_eq!(probes.len(), 2);
    let mut wrong_port = root_address;
    wrong_port.set_port(root_address.port() + 1);
    for (probe, (local, other_local, id, other_id)) in probes
        .into_iter()
        .zip([(9, 10, first, second), (10, 9, second, first)])
    {
        assert_eq!((probe.socket, probe.remote), (local, root_address));
        root_host.borrow_mut().normal.clear();
        root.receive_wire(now + 3, 23, client_address, &probe.payload, &mut deadline)
            .unwrap();
        let replies = std::mem::take(&mut root_host.borrow_mut().normal);
        for (socket, source, accepted) in [
            (-2, root_address, false), // Relay
            (other_local, root_address, false),
            (local, wrong_port, false),
            (local, root_address, true),
            (local, root_address, false),
        ] {
            for (destination, payload) in &replies {
                if *destination == client_address {
                    client
                        .receive_wire(now + 4, socket, source, payload, &mut deadline)
                        .unwrap();
                }
            }
            assert_eq!(client.moon_diagnostic_latency(id).is_some(), accepted);
            assert_eq!(client.moon_diagnostic_latency(other_id), None);
        }
    }

    // A small control message can succeed on a path that cannot fit a
    // measurement. Test both kinds of socket at the native callback, where
    // the 18+4+1024 byte message also carries 36 bytes of envelope overhead.
    for (remote, wider, specific) in [
        (root_address, "10.30.1.0", 32),
        ("[fd30:1::2]:19993".parse().unwrap(), "fd30:1::", 128),
    ] {
        let broad = crate::AddressPrefix {
            address: wider.parse().unwrap(),
            prefix_len: if remote.is_ipv4() { 24 } else { 64 },
        };
        let narrow = crate::AddressPrefix {
            address: remote.ip(),
            prefix_len: specific,
        };
        let wide_config = crate::PhysicalPathConfig {
            mtu: 1400,
            trusted_path_id: 0,
        };
        let narrow_config = crate::PhysicalPathConfig {
            mtu: 880,
            trusted_path_id: 0,
        };
        let udp = ResolvedMoonEndpoint::udp(world, root.id().as_u64(), remote);
        let tcp = ResolvedMoonEndpoint::stream(
            world,
            root.id().as_u64(),
            remote,
            crate::moon_tcp::FIRST_STREAM_SOCKET,
        )
        .unwrap();
        for paths in [
            [(broad, wide_config), (narrow, narrow_config)],
            [(narrow, narrow_config), (broad, wide_config)],
        ] {
            client
                .configure_local(NodeOptions::default(), &paths)
                .unwrap();
            for target in [udp, tcp] {
                let data = [0xa7; 18 + 4 + 1024];
                client_host.borrow_mut().sent.clear();
                assert!(
                    client
                        .send_moon_speed_message(target, None, &[7u8; 31])
                        .unwrap()
                );
                assert_eq!(client_host.borrow_mut().sent.pop().unwrap().remote, remote);
                let err = client
                    .send_moon_speed_message(target, None, &data)
                    .unwrap_err();
                assert!(
                    matches!(&err, crate::RuntimeError::Io(e) if e.kind() == io::ErrorKind::InvalidData)
                );
                assert!(err.to_string().contains("physical path MTU"));
                assert!(client_host.borrow().sent.is_empty());
            }
        }
        client
            .set_physical_path(
                narrow,
                Some(crate::PhysicalPathConfig {
                    mtu: 1081,
                    trusted_path_id: 0,
                }),
            )
            .unwrap();
        assert!(
            client
                .send_moon_speed_message(udp, None, &[7u8; 1046])
                .is_err()
        );
        client
            .set_physical_path(
                narrow,
                Some(crate::PhysicalPathConfig {
                    mtu: 1082,
                    trusted_path_id: 0,
                }),
            )
            .unwrap();
        assert!(
            client
                .send_moon_speed_message(udp, None, &[7u8; 1046])
                .unwrap()
        );
        client.set_physical_path(narrow, None).unwrap();
        assert!(
            client
                .send_moon_speed_message(udp, None, &[7u8; 1046])
                .unwrap()
        );
    }

    root.background_tasks(now + 30_001).unwrap();
    assert!(!root.reply_moon_speed_message(observed, b"stale").unwrap());
}

#[tokio::test]
async fn delivers_native_rule_diagnostics_and_remote_traces() {
    let network = 0xabcde12345000006;
    let sender_address = "10.21.0.1:9993".parse().unwrap();
    let collector_address = "10.21.0.2:9993".parse().unwrap();
    let sender = Identity::generate(None).unwrap();
    let collector = Identity::generate(None).unwrap();
    let sender_home = tempfile::tempdir().unwrap();
    let collector_home = tempfile::tempdir().unwrap();
    let mut sender_state = DirectoryStateStore::open(sender_home.path()).unwrap();
    let mut collector_state = DirectoryStateStore::open(collector_home.path()).unwrap();
    for (state, identity) in [
        (&mut sender_state, &sender),
        (&mut collector_state, &collector),
    ] {
        state
            .save(
                StateKey::IdentitySecret,
                Some(identity.secret_string().unwrap().as_bytes()),
            )
            .unwrap();
    }
    let signer = WorldSigningKey::generate().unwrap();
    let world = collector.address().as_u64();
    let moon = sign_world(
        WorldType::Moon,
        world,
        unix_ms().unwrap() as u64,
        &signer,
        signer.public_key(),
        &[MoonRoot {
            public_identity: collector.public_string().unwrap(),
            stable_endpoints: vec![collector_address],
        }],
    )
    .unwrap();
    sender_state
        .save(StateKey::Moon(world), Some(&moon))
        .unwrap();

    // Load a public test network with a single DROP rule and a trace collector
    // at the native Rules level (hexadecimal f).
    let cached = format!(
        "v=7\nnwid={network:x}\nid={}\nr=1\nts={:x}\nt=1\nf=2\nml=40\nR=\\0\\0\ntt={}\ntl=f\n",
        sender.address(),
        unix_ms().unwrap(),
        collector.address()
    );
    sender_state
        .save(StateKey::Network(network), Some(cached.as_bytes()))
        .unwrap();
    let (outbound_sender, inbound_collector) = mpsc::channel(64);
    let (outbound_collector, inbound_sender) = mpsc::channel(64);
    let receiver_runtime = NodeRuntime::start(
        collector_state,
        TestWire {
            peer: sender_address,
            outbound: outbound_collector,
            inbound: Mutex::new(inbound_collector),
        },
        NodeOptions::default(),
    )
    .await
    .unwrap();
    let sender_runtime = NodeRuntime::start(
        sender_state,
        TestWire {
            peer: collector_address,
            outbound: outbound_sender,
            inbound: Mutex::new(inbound_sender),
        },
        NodeOptions::default(),
    )
    .await
    .unwrap();
    let node = sender_runtime.handle();
    let mut received = receiver_runtime.handle().events();
    #[cfg(feature = "trace")]
    let mut local = node.events();
    let port = node.frame_port(network).await.unwrap();
    let config = node.network(network).await.unwrap().unwrap();
    assert_eq!(config.status, NetworkStatus::Ok);

    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            port.send(OwnedFrame {
                source: config.mac,
                destination: [0xff; 6],
                ether_type: 0x88b5,
                vlan_id: 0,
                payload: b"trace test frame".to_vec(),
            })
            .await
            .unwrap();
            if let Ok(Ok(RuntimeEvent::RemoteTrace { origin, payload })) =
                tokio::time::timeout(Duration::from_millis(150), received.recv()).await
                && payload
                    .split(|byte| *byte == b'\n')
                    .any(|field| field == b"event=2006")
            {
                assert_eq!(origin, sender.address());
                assert!(!payload.contains(&0));
                let fields = String::from_utf8(payload).unwrap();
                assert!(
                    fields
                        .lines()
                        .any(|field| field == format!("networkId={network:x}"))
                );
                assert!(
                    fields
                        .lines()
                        .any(|field| field == "etherType=00000000000088b5")
                );
                assert!(
                    fields
                        .lines()
                        .any(|field| field == "filterResult=0000000000000000")
                );
                assert!(
                    fields
                        .lines()
                        .any(|field| field == "frameData=trace test frame")
                );
                break;
            }
        }
    })
    .await
    .expect("the native filtering trace did not reach the collector");

    #[cfg(feature = "trace")]
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let RuntimeEvent::Trace(message) = local.recv().await.unwrap()
                && message.contains("DROP frame")
            {
                assert!(message.contains(&format!("{network:x}")));
                break;
            }
        }
    })
    .await
    .expect("the native filtering diagnostic did not reach the local listener");

    sender_runtime.shutdown().await.unwrap();
    receiver_runtime.shutdown().await.unwrap();
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn configure_udp_socket_disables_pmtu_discovery_and_dontfrag() {
    use std::os::fd::AsRawFd;

    const IP_MTU_DISCOVER: libc::c_int = 10;
    const IPV6_MTU_DISCOVER: libc::c_int = 23;
    const IPV6_DONTFRAG: libc::c_int = 62;

    fn try_getsockopt_i32(
        fd: std::os::fd::RawFd,
        level: libc::c_int,
        opt: libc::c_int,
    ) -> io::Result<i32> {
        let mut val: libc::c_int = -1;
        let mut len = std::mem::size_of_val(&val) as libc::socklen_t;
        // SAFETY: `fd` is live and `val` matches `c_int` storage.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                level,
                opt,
                (&mut val as *mut libc::c_int).cast(),
                &mut len,
            )
        };
        if rc == 0 {
            Ok(val)
        } else {
            Err(io::Error::last_os_error())
        }
    }

    let v4 = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    crate::configure_udp_socket(&socket2::SockRef::from(&v4), false, false);
    assert_eq!(
        try_getsockopt_i32(v4.as_raw_fd(), libc::IPPROTO_IP, IP_MTU_DISCOVER).unwrap(),
        0
    );

    let v6 = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )
    .unwrap();
    v6.set_only_v6(false).unwrap();
    crate::configure_udp_socket(&socket2::SockRef::from(&v6), true, true);
    assert_eq!(
        try_getsockopt_i32(v6.as_raw_fd(), libc::IPPROTO_IP, IP_MTU_DISCOVER).unwrap(),
        0
    );
    assert_eq!(
        try_getsockopt_i32(v6.as_raw_fd(), libc::IPPROTO_IPV6, IPV6_MTU_DISCOVER).unwrap(),
        0
    );
    // User-mode QEMU does not translate IPV6_DONTFRAG on getsockopt.
    match try_getsockopt_i32(v6.as_raw_fd(), libc::IPPROTO_IPV6, IPV6_DONTFRAG) {
        Ok(val) => assert_eq!(val, 0),
        Err(err)
            if matches!(
                err.raw_os_error(),
                Some(libc::ENOPROTOOPT | libc::EOPNOTSUPP)
            ) => {}
        Err(err) => panic!("getsockopt(IPPROTO_IPV6, IPV6_DONTFRAG) failed: {err}"),
    }
}

#[test]
fn fragmented_frames_reassemble_past_32_and_data_preserves_hello_reply() {
    struct CaptureHost {
        out: Vec<(SocketAddr, Vec<u8>)>,
        frames: Vec<Vec<u8>>,
    }

    impl crate::Host for CaptureHost {
        fn send_wire(&mut self, packet: crate::WirePacket<'_>) -> io::Result<()> {
            self.out.push((packet.remote, packet.payload.to_vec()));
            Ok(())
        }

        fn deliver_frame(&mut self, _network: u64, frame: crate::EthernetFrame<'_>) {
            self.frames.push(frame.payload.to_vec());
        }

        fn configure_port(
            &mut self,
            _operation: crate::PortOperation,
            _config: crate::NetworkConfig,
        ) -> io::Result<()> {
            Ok(())
        }
    }

    let network = 0xabcde12345000007;
    let sender_address: SocketAddr = "10.21.1.1:9993".parse().unwrap();
    let receiver_address: SocketAddr = "10.21.1.2:9993".parse().unwrap();
    let sender_id = Identity::generate(None).unwrap();
    let receiver_id = Identity::generate(None).unwrap();
    let sender_dir = tempfile::tempdir().unwrap();
    let receiver_dir = tempfile::tempdir().unwrap();
    let mut sender_state = DirectoryStateStore::open(sender_dir.path()).unwrap();
    let mut receiver_state = DirectoryStateStore::open(receiver_dir.path()).unwrap();
    for (state, identity) in [
        (&mut sender_state, &sender_id),
        (&mut receiver_state, &receiver_id),
    ] {
        state
            .save(
                StateKey::IdentitySecret,
                Some(identity.secret_string().unwrap().as_bytes()),
            )
            .unwrap();
    }
    let now = unix_ms().unwrap();
    let signer = WorldSigningKey::generate().unwrap();
    let world = receiver_id.address().as_u64();
    let moon = sign_world(
        WorldType::Moon,
        world,
        now as u64,
        &signer,
        signer.public_key(),
        &[MoonRoot {
            public_identity: receiver_id.public_string().unwrap(),
            stable_endpoints: vec![receiver_address],
        }],
    )
    .unwrap();
    sender_state
        .save(StateKey::Moon(world), Some(&moon))
        .unwrap();
    for (state, identity) in [
        (&mut sender_state, &sender_id),
        (&mut receiver_state, &receiver_id),
    ] {
        // Cached public network with default 2800-byte MTU and accept-all rule.
        let cached = format!(
            "v=7\nnwid={network:x}\nid={}\nr=1\nts={now:x}\nt=1\nf=2\nml=40\nR=\x01\\0\n",
            identity.address()
        );
        state
            .save(StateKey::Network(network), Some(cached.as_bytes()))
            .unwrap();
    }

    let sender_host = std::rc::Rc::new(std::cell::RefCell::new(CaptureHost {
        out: Vec::new(),
        frames: Vec::new(),
    }));
    let receiver_host = std::rc::Rc::new(std::cell::RefCell::new(CaptureHost {
        out: Vec::new(),
        frames: Vec::new(),
    }));

    struct SharedHost(std::rc::Rc<std::cell::RefCell<CaptureHost>>);
    impl crate::Host for SharedHost {
        fn send_wire(&mut self, packet: crate::WirePacket<'_>) -> io::Result<()> {
            self.0.borrow_mut().send_wire(packet)
        }
        fn deliver_frame(&mut self, network: u64, frame: crate::EthernetFrame<'_>) {
            self.0.borrow_mut().deliver_frame(network, frame);
        }
        fn configure_port(
            &mut self,
            operation: crate::PortOperation,
            config: crate::NetworkConfig,
        ) -> io::Result<()> {
            self.0.borrow_mut().configure_port(operation, config)
        }
    }

    let mut sender = crate::Node::with_host(
        sender_state,
        SharedHost(sender_host.clone()),
        NodeOptions::default(),
        now,
    )
    .unwrap();
    let mut receiver = crate::Node::with_host(
        receiver_state,
        SharedHost(receiver_host.clone()),
        NodeOptions::default(),
        now,
    )
    .unwrap();
    sender.orbit(world, None).unwrap();
    assert!(sender.restore_network(network).unwrap());
    assert!(receiver.restore_network(network).unwrap());

    let mut deadline = now;
    let pump = |t: i64,
                sender: &mut crate::Node<DirectoryStateStore>,
                receiver: &mut crate::Node<DirectoryStateStore>,
                deadline: &mut i64| {
        for _ in 0..8 {
            let s_pkts = std::mem::take(&mut sender_host.borrow_mut().out);
            let r_pkts = std::mem::take(&mut receiver_host.borrow_mut().out);
            if s_pkts.is_empty() && r_pkts.is_empty() {
                break;
            }
            for (_, pkt) in s_pkts {
                receiver
                    .receive_wire(t, 0, sender_address, &pkt, deadline)
                    .unwrap();
            }
            for (_, pkt) in r_pkts {
                sender
                    .receive_wire(t, 0, receiver_address, &pkt, deadline)
                    .unwrap();
            }
        }
    };
    sender.background_tasks(now).unwrap();
    receiver.background_tasks(now).unwrap();
    pump(now, &mut sender, &mut receiver, &mut deadline);

    let sender_mac = sender.network(network).unwrap().mac;
    let receiver_mac = receiver.network(network).unwrap().mac;
    sender_host.borrow_mut().out.clear();
    receiver_host.borrow_mut().frames.clear();

    // Send 40 fragmented 2800-byte frames, delivering all 40 heads before all 40 tails.
    const FRAMES: usize = 40;
    for i in 0..FRAMES {
        let mut payload = vec![0x42; 2800];
        payload[0] = i as u8;
        sender
            .send_frame(
                now,
                network,
                crate::EthernetFrame {
                    source: sender_mac,
                    destination: receiver_mac,
                    ether_type: 0x88b5,
                    vlan_id: 0,
                    payload: &payload,
                },
                &mut deadline,
            )
            .unwrap();
    }
    let packets = std::mem::take(&mut sender_host.borrow_mut().out);
    let (tails, heads): (Vec<_>, Vec<_>) = packets
        .into_iter()
        .partition(|(_, pkt)| pkt.len() >= 14 && pkt[13] == 0xff);
    assert_eq!(heads.len(), FRAMES, "expected 40 fragmented heads");
    assert_eq!(tails.len(), FRAMES, "expected 40 fragmented tails");
    for (_, pkt) in heads {
        receiver
            .receive_wire(now, 0, sender_address, &pkt, &mut deadline)
            .unwrap();
    }
    for (_, pkt) in tails {
        receiver
            .receive_wire(now, 0, sender_address, &pkt, &mut deadline)
            .unwrap();
    }
    assert_eq!(
        receiver_host.borrow().frames.len(),
        FRAMES,
        "all 40 out-of-order fragmented frames must reassemble"
    );

    // Hold a HELLO reply across 9,000 VERB_FRAMEs (> 8,192 _expectingRepliesTo slots).
    let hello_time = now + 61_000;
    sender_host.borrow_mut().out.clear();
    receiver_host.borrow_mut().out.clear();
    sender.background_tasks(hello_time).unwrap();
    let hello_pkts = std::mem::take(&mut sender_host.borrow_mut().out);
    assert!(!hello_pkts.is_empty(), "expected periodic HELLO");
    for (_, pkt) in hello_pkts {
        receiver
            .receive_wire(hello_time, 0, sender_address, &pkt, &mut deadline)
            .unwrap();
    }
    let held_ok = std::mem::take(&mut receiver_host.borrow_mut().out);
    assert!(!held_ok.is_empty(), "expected OK(HELLO) reply");

    let before_lr = sender
        .peer(receiver_id.address().as_u64())
        .unwrap()
        .unwrap()
        .paths
        .iter()
        .map(|p| p.last_receive)
        .max()
        .unwrap_or(0);
    for _ in 0..9_000 {
        sender
            .send_frame(
                hello_time,
                network,
                crate::EthernetFrame {
                    source: sender_mac,
                    destination: receiver_mac,
                    ether_type: 0x88b5,
                    vlan_id: 0,
                    payload: &[0x11; 64],
                },
                &mut deadline,
            )
            .unwrap();
    }
    sender_host.borrow_mut().out.clear();
    let reply_time = hello_time + 500;
    for (_, pkt) in held_ok {
        sender
            .receive_wire(reply_time, 0, receiver_address, &pkt, &mut deadline)
            .unwrap();
    }
    let after_lr = sender
        .peer(receiver_id.address().as_u64())
        .unwrap()
        .unwrap()
        .paths
        .iter()
        .map(|p| p.last_receive)
        .max()
        .unwrap_or(0);
    assert!(
        after_lr >= reply_time as u64 && after_lr > before_lr,
        "OK(HELLO) must not be evicted by VERB_FRAME burst (before={before_lr}, after={after_lr}, reply_time={reply_time})"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn emsgsize_hint_clamps_path_mtu_and_fragments_subsequent_frames() {
    let network = 0xabcde12345000011;
    let sender_address: SocketAddr = "10.22.1.1:9993".parse().unwrap();
    let receiver_address: SocketAddr = "10.22.1.2:9993".parse().unwrap();
    let sender_id = Identity::generate(None).unwrap();
    let receiver_id = Identity::generate(None).unwrap();
    let sender_dir = tempfile::tempdir().unwrap();
    let receiver_dir = tempfile::tempdir().unwrap();
    let mut sender_state = DirectoryStateStore::open(sender_dir.path()).unwrap();
    let mut receiver_state = DirectoryStateStore::open(receiver_dir.path()).unwrap();
    for (state, identity) in [
        (&mut sender_state, &sender_id),
        (&mut receiver_state, &receiver_id),
    ] {
        state
            .save(
                StateKey::IdentitySecret,
                Some(identity.secret_string().unwrap().as_bytes()),
            )
            .unwrap();
    }
    let now = unix_ms().unwrap();
    let signer = WorldSigningKey::generate().unwrap();
    let world = receiver_id.address().as_u64();
    let moon = sign_world(
        WorldType::Moon,
        world,
        now as u64,
        &signer,
        signer.public_key(),
        &[MoonRoot {
            public_identity: receiver_id.public_string().unwrap(),
            stable_endpoints: vec![receiver_address],
        }],
    )
    .unwrap();
    sender_state
        .save(StateKey::Moon(world), Some(&moon))
        .unwrap();
    for (state, identity) in [
        (&mut sender_state, &sender_id),
        (&mut receiver_state, &receiver_id),
    ] {
        let cached = format!(
            "v=7\nnwid={network:x}\nid={}\nr=1\nts={now:x}\nt=1\nf=2\nml=40\nR=\x01\\0\n",
            identity.address()
        );
        state
            .save(StateKey::Network(network), Some(cached.as_bytes()))
            .unwrap();
    }

    let (to_runtime_tx, to_runtime_rx) = mpsc::channel::<Vec<u8>>(64);
    let (from_runtime_tx, mut from_runtime_rx) = mpsc::channel::<Vec<u8>>(128);
    let reject_oversize = Arc::new(std::sync::atomic::AtomicBool::new(true));

    struct MtuTestWire {
        peer: SocketAddr,
        inbound: Mutex<mpsc::Receiver<Vec<u8>>>,
        outbound: mpsc::Sender<Vec<u8>>,
        reject_oversize: Arc<std::sync::atomic::AtomicBool>,
    }

    impl WireTransport for MtuTestWire {
        async fn receive(&self, buffer: &mut [u8]) -> io::Result<IncomingPacket> {
            let Some(bytes) = self.inbound.lock().await.recv().await else {
                return std::future::pending().await;
            };
            buffer[..bytes.len()].copy_from_slice(&bytes);
            Ok(IncomingPacket {
                socket: 0,
                remote: self.peer,
                length: bytes.len(),
            })
        }

        async fn send(&self, packet: OutgoingPacket) -> io::Result<()> {
            if packet.payload.len() > 1400
                && self
                    .reject_oversize
                    .load(std::sync::atomic::Ordering::Acquire)
            {
                let _ = self.outbound.send(packet.payload).await;
                return Err(io::Error::from_raw_os_error(libc::EMSGSIZE));
            }
            let _ = self.outbound.send(packet.payload).await;
            Ok(())
        }
    }

    struct CaptureHost(std::rc::Rc<std::cell::RefCell<Vec<Vec<u8>>>>);
    impl crate::Host for CaptureHost {
        fn send_wire(&mut self, packet: crate::WirePacket<'_>) -> io::Result<()> {
            self.0.borrow_mut().push(packet.payload.to_vec());
            Ok(())
        }
        fn deliver_frame(&mut self, _network: u64, _frame: crate::EthernetFrame<'_>) {}
        fn configure_port(
            &mut self,
            _operation: crate::PortOperation,
            _config: crate::NetworkConfig,
        ) -> io::Result<()> {
            Ok(())
        }
    }

    let runtime = NodeRuntime::start(
        sender_state,
        MtuTestWire {
            peer: receiver_address,
            inbound: Mutex::new(to_runtime_rx),
            outbound: from_runtime_tx,
            reject_oversize: reject_oversize.clone(),
        },
        NodeOptions::default(),
    )
    .await
    .unwrap();
    let handle = runtime.handle();
    let receiver_out = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let mut receiver = crate::Node::with_host(
        receiver_state,
        CaptureHost(receiver_out.clone()),
        NodeOptions::default(),
        now,
    )
    .unwrap();
    assert!(receiver.restore_network(network).unwrap());
    let mut deadline = now;
    let receiver_mac = receiver.network(network).unwrap().mac;
    let sender_mac = handle.network(network).await.unwrap().unwrap().mac;

    handle.orbit(world, None).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            while let Ok(pkt) = from_runtime_rx.try_recv() {
                receiver
                    .receive_wire(unix_ms().unwrap(), 0, sender_address, &pkt, &mut deadline)
                    .unwrap();
            }
            let queued = std::mem::take(&mut *receiver_out.borrow_mut());
            for pkt in queued {
                let _ = to_runtime_tx.send(pkt).await;
            }
            if handle.peer(world).await.unwrap().is_some_and(|peer| {
                peer.paths
                    .iter()
                    .any(|path| !path.expired && path.last_receive > 0)
            }) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    let port = handle.frame_port(network).await.unwrap();
    while from_runtime_rx.try_recv().is_ok() {}
    port.send(OwnedFrame {
        source: sender_mac,
        destination: receiver_mac,
        ether_type: 0x88b5,
        vlan_id: 0,
        payload: vec![0x33; 2000],
    })
    .await
    .unwrap();
    let first = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let pkt = from_runtime_rx.recv().await.unwrap();
            if pkt.len() > 1400 {
                return pkt;
            }
        }
    })
    .await
    .expect("expected initial head packet > 1400 bytes");
    assert!(first.len() > 1400);
    while from_runtime_rx.try_recv().is_ok() {}
    // Allow drive() to process the EMSGSIZE hint from send_packets().
    tokio::time::sleep(Duration::from_millis(50)).await;
    reject_oversize.store(false, std::sync::atomic::Ordering::Release);

    port.send(OwnedFrame {
        source: sender_mac,
        destination: receiver_mac,
        ether_type: 0x88b5,
        vlan_id: 0,
        payload: vec![0x44; 2000],
    })
    .await
    .unwrap();
    let mut second_packets = Vec::new();
    let deadline_at = tokio::time::Instant::now() + Duration::from_millis(500);
    while tokio::time::Instant::now() < deadline_at {
        match tokio::time::timeout(Duration::from_millis(80), from_runtime_rx.recv()).await {
            Ok(Some(pkt)) if pkt.len() > 200 => second_packets.push(pkt),
            Ok(Some(_)) => continue,
            _ => break,
        }
    }
    assert!(
        second_packets.len() >= 2,
        "expected fragmented packets after MTU clamp"
    );
    assert!(
        second_packets.iter().all(|pkt| pkt.len() <= 1400),
        "expected all packets <= 1400 after EMSGSIZE backoff, got {:?}",
        second_packets.iter().map(Vec::len).collect::<Vec<_>>()
    );
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn tx_gate_applies_backpressure_and_resumes_on_drain() {
    let gate = Arc::new(worker::TxGate::default());
    assert!(!gate.is_congested());
    for _ in 0..192 {
        gate.add(1);
    }
    assert!(gate.is_congested());
    let waiter = {
        let gate = gate.clone();
        tokio::spawn(async move {
            gate.wait_ready().await;
        })
    };
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(!waiter.is_finished(), "wait_ready must block at high water");
    gate.remove(1);
    tokio::time::timeout(Duration::from_secs(1), waiter)
        .await
        .unwrap()
        .unwrap();
    assert!(!gate.is_congested());
}

#[test]
fn dead_direct_path_fails_over_to_alive_relay_and_nat_rebind_replaces_after_5s() {
    type CapturedPackets = std::rc::Rc<std::cell::RefCell<Vec<(SocketAddr, Vec<u8>)>>>;
    struct CaptureHost(CapturedPackets);
    impl crate::Host for CaptureHost {
        fn send_wire(&mut self, packet: crate::WirePacket<'_>) -> io::Result<()> {
            self.0
                .borrow_mut()
                .push((packet.remote, packet.payload.to_vec()));
            Ok(())
        }
        fn deliver_frame(&mut self, _network: u64, _frame: crate::EthernetFrame<'_>) {}
        fn configure_port(
            &mut self,
            _operation: crate::PortOperation,
            _config: crate::NetworkConfig,
        ) -> io::Result<()> {
            Ok(())
        }
    }

    let network = 0xabcde12345000012;
    let sender_address: SocketAddr = "192.0.2.1:9993".parse().unwrap();
    let peer_address: SocketAddr = "198.51.100.2:9993".parse().unwrap();
    let peer_rebound: SocketAddr = "198.51.100.2:19993".parse().unwrap();
    let relay_address: SocketAddr = "203.0.113.9:9993".parse().unwrap();
    let sender_id = Identity::generate(None).unwrap();
    let peer_id = Identity::generate(None).unwrap();
    let relay_id = Identity::generate(None).unwrap();
    let sender_dir = tempfile::tempdir().unwrap();
    let peer_dir = tempfile::tempdir().unwrap();
    let relay_dir = tempfile::tempdir().unwrap();
    let mut sender_state = DirectoryStateStore::open(sender_dir.path()).unwrap();
    let mut peer_state = DirectoryStateStore::open(peer_dir.path()).unwrap();
    let mut relay_state = DirectoryStateStore::open(relay_dir.path()).unwrap();
    for (state, identity) in [
        (&mut sender_state, &sender_id),
        (&mut peer_state, &peer_id),
        (&mut relay_state, &relay_id),
    ] {
        state
            .save(
                StateKey::IdentitySecret,
                Some(identity.secret_string().unwrap().as_bytes()),
            )
            .unwrap();
    }
    let now = unix_ms().unwrap();
    let signer = WorldSigningKey::generate().unwrap();
    let world = relay_id.address().as_u64();
    let moon = sign_world(
        WorldType::Moon,
        world,
        now as u64,
        &signer,
        signer.public_key(),
        &[MoonRoot {
            public_identity: relay_id.public_string().unwrap(),
            stable_endpoints: vec![relay_address],
        }],
    )
    .unwrap();
    sender_state
        .save(StateKey::Moon(world), Some(&moon))
        .unwrap();
    peer_state.save(StateKey::Moon(world), Some(&moon)).unwrap();
    relay_state
        .save(StateKey::Moon(world), Some(&moon))
        .unwrap();
    for (state, identity) in [(&mut sender_state, &sender_id), (&mut peer_state, &peer_id)] {
        let cached = format!(
            "v=7\nnwid={network:x}\nid={}\nr=1\nts={now:x}\nt=1\nf=2\nml=40\nR=\x01\\0\n",
            identity.address()
        );
        state
            .save(StateKey::Network(network), Some(cached.as_bytes()))
            .unwrap();
    }

    let sender_out = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let peer_out = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let relay_out = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let mut sender = crate::Node::with_host(
        sender_state,
        CaptureHost(sender_out.clone()),
        NodeOptions::default(),
        now,
    )
    .unwrap();
    let mut peer = crate::Node::with_host(
        peer_state,
        CaptureHost(peer_out.clone()),
        NodeOptions::default(),
        now,
    )
    .unwrap();
    let mut relay = crate::Node::with_host(
        relay_state,
        CaptureHost(relay_out.clone()),
        NodeOptions::default(),
        now,
    )
    .unwrap();
    sender.orbit(world, None).unwrap();
    peer.orbit(world, None).unwrap();
    relay.orbit(world, None).unwrap();
    assert!(sender.restore_network(network).unwrap());
    assert!(peer.restore_network(network).unwrap());
    let mut deadline = now;

    // Bring up sender <-> relay and peer <-> relay paths (spaced past identity rate gate).
    sender.background_tasks(now).unwrap();
    for (dst, pkt) in std::mem::take(&mut *sender_out.borrow_mut()) {
        if dst == relay_address {
            relay
                .receive_wire(now, 0, sender_address, &pkt, &mut deadline)
                .unwrap();
        }
    }
    let peer_join = now + 2_000;
    peer.background_tasks(peer_join).unwrap();
    for (dst, pkt) in std::mem::take(&mut *peer_out.borrow_mut()) {
        if dst == relay_address {
            relay
                .receive_wire(peer_join, 0, peer_address, &pkt, &mut deadline)
                .unwrap();
        }
    }
    for (dst, pkt) in std::mem::take(&mut *relay_out.borrow_mut()) {
        if dst == sender_address {
            sender
                .receive_wire(peer_join, 0, relay_address, &pkt, &mut deadline)
                .unwrap();
        } else if dst == peer_address {
            peer.receive_wire(peer_join, 0, relay_address, &pkt, &mut deadline)
                .unwrap();
        }
    }
    let now = peer_join;

    // Exchange peer identities via relay and establish a direct path at peer_address.
    let sender_mac = sender.network(network).unwrap().mac;
    let peer_mac = peer.network(network).unwrap().mac;
    peer.send_frame(
        now,
        network,
        crate::EthernetFrame {
            source: peer_mac,
            destination: sender_mac,
            ether_type: 0x88b5,
            vlan_id: 0,
            payload: b"hello-direct",
        },
        &mut deadline,
    )
    .unwrap();
    for _ in 0..16 {
        for (dst, pkt) in std::mem::take(&mut *peer_out.borrow_mut()) {
            if dst == relay_address {
                relay
                    .receive_wire(now, 0, peer_address, &pkt, &mut deadline)
                    .unwrap();
            } else {
                sender
                    .receive_wire(now, 0, peer_address, &pkt, &mut deadline)
                    .unwrap();
            }
        }
        for (dst, pkt) in std::mem::take(&mut *sender_out.borrow_mut()) {
            if dst == relay_address {
                relay
                    .receive_wire(now, 0, sender_address, &pkt, &mut deadline)
                    .unwrap();
            } else {
                peer.receive_wire(now, 0, sender_address, &pkt, &mut deadline)
                    .unwrap();
            }
        }
        for (dst, pkt) in std::mem::take(&mut *relay_out.borrow_mut()) {
            if dst == sender_address {
                sender
                    .receive_wire(now, 0, relay_address, &pkt, &mut deadline)
                    .unwrap();
            } else if dst == peer_address {
                peer.receive_wire(now, 0, relay_address, &pkt, &mut deadline)
                    .unwrap();
            }
        }
    }
    // Also send a direct frame from peer at peer_address so sender confirms peer's direct path.
    if !sender
        .peer(peer_id.address().as_u64())
        .unwrap()
        .is_some_and(|p| p.paths.iter().any(|path| path.remote == peer_address))
    {
        peer.send_frame(
            now + 100,
            network,
            crate::EthernetFrame {
                source: peer_mac,
                destination: sender_mac,
                ether_type: 0x88b5,
                vlan_id: 0,
                payload: b"hello-direct-2",
            },
            &mut deadline,
        )
        .unwrap();
        for _ in 0..4 {
            for (_, pkt) in std::mem::take(&mut *peer_out.borrow_mut()) {
                sender
                    .receive_wire(now + 100, 0, peer_address, &pkt, &mut deadline)
                    .unwrap();
            }
            for (dst, pkt) in std::mem::take(&mut *sender_out.borrow_mut()) {
                if dst == peer_address {
                    peer.receive_wire(now + 100, 0, sender_address, &pkt, &mut deadline)
                        .unwrap();
                }
            }
        }
    }
    assert!(
        sender
            .peer(peer_id.address().as_u64())
            .unwrap()
            .is_some_and(|p| p
                .paths
                .iter()
                .any(|path| path.remote == peer_address && !path.expired)),
        "expected direct path to peer at {peer_address}"
    );

    // After 6s silence (< 19s alive timeout), an authenticated OK(HELLO) from the same IP on a new port must rebind.
    let rebind_time = now + 6_000;
    sender_out.borrow_mut().clear();
    sender.background_tasks(rebind_time).unwrap();
    let rebind_probe: Vec<_> = std::mem::take(&mut *sender_out.borrow_mut())
        .into_iter()
        .filter(|(dst, _)| *dst == peer_address)
        .collect();
    if rebind_probe.is_empty() {
        // Trigger a fresh HELLO/ECHO from peer at the new port so sender answers and peer replies OK.
        peer.send_frame(
            rebind_time,
            network,
            crate::EthernetFrame {
                source: peer_mac,
                destination: sender_mac,
                ether_type: 0x88b5,
                vlan_id: 0,
                payload: b"rebind",
            },
            &mut deadline,
        )
        .unwrap();
        for _ in 0..4 {
            for (_, pkt) in std::mem::take(&mut *peer_out.borrow_mut()) {
                sender
                    .receive_wire(rebind_time, 0, peer_rebound, &pkt, &mut deadline)
                    .unwrap();
            }
            for (dst, pkt) in std::mem::take(&mut *sender_out.borrow_mut()) {
                if dst == peer_rebound || dst == peer_address {
                    peer.receive_wire(rebind_time, 0, sender_address, &pkt, &mut deadline)
                        .unwrap();
                }
            }
        }
    } else {
        for (_, pkt) in rebind_probe {
            peer.receive_wire(rebind_time, 0, sender_address, &pkt, &mut deadline)
                .unwrap();
        }
        for (_, pkt) in std::mem::take(&mut *peer_out.borrow_mut()) {
            sender
                .receive_wire(rebind_time, 0, peer_rebound, &pkt, &mut deadline)
                .unwrap();
        }
    }
    assert!(
        sender
            .peer(peer_id.address().as_u64())
            .unwrap()
            .unwrap()
            .paths
            .iter()
            .any(|p| p.remote == peer_rebound),
        "expected same-IP NAT rebind to {peer_rebound} after 6s silence"
    );
    assert!(
        sender
            .peer(peer_id.address().as_u64())
            .unwrap()
            .unwrap()
            .paths
            .iter()
            .all(|p| p.remote != peer_address),
        "expected old path {peer_address} to be replaced in-place by {peer_rebound}"
    );

    // Keep outbound traffic flowing to peer while peer sends nothing back; heartbeat must still fire after 14s.
    let quiet_start = rebind_time;
    for step in [5_000_i64, 10_000, 14_500] {
        sender
            .send_frame(
                quiet_start + step,
                network,
                crate::EthernetFrame {
                    source: sender_mac,
                    destination: peer_mac,
                    ether_type: 0x88b5,
                    vlan_id: 0,
                    payload: b"keep-tx-busy",
                },
                &mut deadline,
            )
            .unwrap();
    }
    sender_out.borrow_mut().clear();
    sender.background_tasks(quiet_start + 15_000).unwrap();
    let hb_out = std::mem::take(&mut *sender_out.borrow_mut());
    assert!(
        hb_out.iter().any(|(dst, _)| *dst == peer_rebound),
        "expected heartbeat probe to {peer_rebound} despite continuous outbound traffic"
    );

    // Keep relay alive at +15s while peer stays silent until +20s (> 19s alive threshold, << 243s expiration).
    let failover_time = quiet_start + 20_000;
    relay_out.borrow_mut().clear();
    for (dst, pkt) in hb_out {
        if dst == relay_address {
            relay
                .receive_wire(quiet_start + 15_000, 0, sender_address, &pkt, &mut deadline)
                .unwrap();
        }
    }
    for (_, pkt) in std::mem::take(&mut *relay_out.borrow_mut()) {
        sender
            .receive_wire(quiet_start + 15_000, 0, relay_address, &pkt, &mut deadline)
            .unwrap();
    }
    sender_out.borrow_mut().clear();
    sender
        .send_frame(
            failover_time,
            network,
            crate::EthernetFrame {
                source: sender_mac,
                destination: peer_mac,
                ether_type: 0x88b5,
                vlan_id: 0,
                payload: b"must-failover-to-relay",
            },
            &mut deadline,
        )
        .unwrap();
    let failover_out = std::mem::take(&mut *sender_out.borrow_mut());
    assert!(
        failover_out.iter().any(|(dst, _)| *dst == relay_address),
        "expected dead direct path (>19s silent) to fail over to alive relay {relay_address}, got {:?}",
        failover_out.iter().map(|(dst, _)| dst).collect::<Vec<_>>()
    );
}
