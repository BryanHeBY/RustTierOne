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
