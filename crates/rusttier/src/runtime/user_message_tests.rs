use std::ffi::{CStr, c_int, c_uint, c_void};
use std::mem::MaybeUninit;
use std::ptr;
use std::slice;

use rusttier_sys as ffi;
use tokio::sync::Mutex;

use super::*;
use crate::{
    DirectoryStateStore, IncomingPacket, MoonRoot, StateKey, WorldSigningKey, WorldType, net,
    sign_world,
};

struct TestWire {
    peer: SocketAddr,
    outbound: mpsc::Sender<Vec<u8>>,
    inbound: Mutex<mpsc::Receiver<Vec<u8>>>,
}

impl WireTransport for TestWire {
    async fn receive(&self, buffer: &mut [u8]) -> io::Result<IncomingPacket> {
        let bytes = self
            .inbound
            .lock()
            .await
            .recv()
            .await
            .ok_or(io::ErrorKind::BrokenPipe)?;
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
        });
        let callbacks = ffi::ZT_Node_Callbacks {
            version: 0,
            stateGetFunction: Some(missing_state),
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

unsafe extern "C" fn missing_state(
    _: *mut ffi::ZT_Node,
    _: *mut c_void,
    _: *mut c_void,
    _: ffi::ZT_StateObjectType,
    _: *const u64,
    _: *mut c_void,
    _: c_uint,
) -> c_int {
    -1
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
    let mut store = DirectoryStateStore::open(dir.path()).unwrap();
    let signer = WorldSigningKey::generate().unwrap();
    let moon = sign_world(
        WorldType::Moon,
        peer_id,
        unix_ms().unwrap() as u64,
        &signer,
        signer.public_key(),
        &[root],
    )
    .unwrap();
    store.save(StateKey::Moon(peer_id), Some(&moon)).unwrap();
    let runtime = NodeRuntime::start(
        store,
        TestWire {
            peer: native_endpoint,
            outbound: to_native,
            inbound: Mutex::new(rust_inbound),
        },
        NodeOptions::default(),
    )
    .await
    .unwrap();
    let node = runtime.handle();
    let mut events = node.events();
    let exchange = async {
        loop {
            if node.peers().await.unwrap().iter().any(|peer| {
                peer.id.as_u64() == peer_id && peer.paths.iter().any(|path| path.preferred)
            }) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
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
