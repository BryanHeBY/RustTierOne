//! Adapt borrowed C callbacks to the node's synchronous host and state store.

use std::ffi::c_void;
use std::io;
use std::mem::offset_of;
use std::net::SocketAddr;
use std::ptr;

use rusttier::{
    EthernetFrame, Host, NetworkConfig, NodeEvent, NodeId, PathFamily, PortOperation, StateKey,
    StateStore, UserMessage, WirePacket,
};

use crate::snapshots::{RtNetworkInfo, RtNetworkSnapshot};
use crate::types::{NOT_FOUND, OK, RtBytes, RtEndpoint, RtFrame, RtResult, sized_field};

type StateGet = unsafe extern "C" fn(*mut c_void, u32, u64, *mut u8, usize, *mut usize) -> RtResult;
type StatePut = unsafe extern "C" fn(*mut c_void, u32, u64, u32, RtBytes) -> RtResult;
type SendWire = unsafe extern "C" fn(*mut c_void, i64, *const RtEndpoint, RtBytes, u32) -> RtResult;
type ReceiveFrame = unsafe extern "C" fn(*mut c_void, u64, *const RtFrame);
type ConfigurePort = unsafe extern "C" fn(*mut c_void, u32, *const RtNetworkInfo) -> RtResult;
type Event = unsafe extern "C" fn(*mut c_void, u32);
type PathCheck = unsafe extern "C" fn(*mut c_void, u64, i64, *const RtEndpoint) -> u32;
type PathLookup = unsafe extern "C" fn(*mut c_void, u64, u16, *mut RtEndpoint) -> u32;
type ReceiveMessage = unsafe extern "C" fn(*mut c_void, u64, u64, RtBytes);

#[repr(C)]
pub struct RtNodeCallbacks {
    struct_size: usize,
    state_get: Option<StateGet>,
    state_put: Option<StatePut>,
    send_wire: Option<SendWire>,
    receive_frame: Option<ReceiveFrame>,
    configure_port: Option<ConfigurePort>,
    event: Option<Event>,
    path_check: Option<PathCheck>,
    path_lookup: Option<PathLookup>,
    receive_user_message: Option<ReceiveMessage>,
}

#[derive(Clone, Copy)]
pub(crate) struct CallbackStore {
    user: *mut c_void,
    get: StateGet,
    put: StatePut,
}

pub(crate) struct CallbackHost {
    user: *mut c_void,
    send: SendWire,
    receive: ReceiveFrame,
    configure: ConfigurePort,
    event: Option<Event>,
    path_check: Option<PathCheck>,
    path_lookup: Option<PathLookup>,
    receive_user_message: Option<ReceiveMessage>,
}

/// Copy the known callback fields, accepting an older or newer table prefix.
pub(crate) unsafe fn read_callbacks(
    table: *const RtNodeCallbacks,
    user: *mut c_void,
) -> Option<(CallbackStore, CallbackHost)> {
    if table.is_null() {
        return None;
    }
    // SAFETY: A non-null input starts with an initialized size_t.
    let size = unsafe { table.cast::<usize>().read_unaligned() };
    macro_rules! read {
        ($field:ident) => {{
            // SAFETY: The C caller supplies its actual table size and initialized fields.
            unsafe { sized_field(table.cast(), size, offset_of!(RtNodeCallbacks, $field)) }
                .flatten()
        }};
    }
    Some((
        CallbackStore {
            user,
            get: read!(state_get)?,
            put: read!(state_put)?,
        },
        CallbackHost {
            user,
            send: read!(send_wire)?,
            receive: read!(receive_frame)?,
            configure: read!(configure_port)?,
            event: read!(event),
            path_check: read!(path_check),
            path_lookup: read!(path_lookup),
            receive_user_message: read!(receive_user_message),
        },
    ))
}

fn state_id(key: StateKey) -> (u32, u64) {
    match key {
        StateKey::IdentityPublic => (1, 0),
        StateKey::IdentitySecret => (2, 0),
        StateKey::Planet => (3, 0),
        StateKey::Moon(id) => (4, id),
        StateKey::MoonOrbit(id) => (7, id),
        StateKey::Peer(id) => (5, id),
        StateKey::Network(id) => (6, id),
        StateKey::PausedNetworks => (8, 0),
    }
}

fn callback_result(code: RtResult) -> io::Result<()> {
    if code == OK {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "RustTier C callback returned {code}"
        )))
    }
}

impl CallbackStore {
    fn read(&self, key: StateKey, buffer: &mut [u8]) -> io::Result<Option<usize>> {
        let (kind, id) = state_id(key);
        let mut full_size = 0;
        let data = if buffer.is_empty() {
            ptr::null_mut()
        } else {
            buffer.as_mut_ptr()
        };
        // SAFETY: The buffer and result size are writable for this synchronous callback.
        let result = unsafe { (self.get)(self.user, kind, id, data, buffer.len(), &mut full_size) };
        match result {
            NOT_FOUND => Ok(None),
            OK => Ok(Some(full_size)),
            other => callback_result(other).map(|()| None),
        }
    }
}

impl StateStore for CallbackStore {
    fn load(&mut self, key: StateKey) -> io::Result<Option<Vec<u8>>> {
        let Some(size) = self.read(key, &mut [])? else {
            return Ok(None);
        };
        let mut buffer = Vec::new();
        buffer.try_reserve_exact(size).map_err(io::Error::other)?;
        buffer.resize(size, 0);
        match self.read(key, &mut buffer)? {
            Some(actual) if actual <= size => {
                buffer.truncate(actual);
                Ok(Some(buffer))
            }
            Some(_) => Err(io::Error::other("state grew during read")),
            None => Ok(None),
        }
    }

    fn load_prefix(&mut self, key: StateKey, limit: usize) -> io::Result<Option<Vec<u8>>> {
        let mut buffer = vec![0; limit];
        let Some(size) = self.read(key, &mut buffer)? else {
            return Ok(None);
        };
        buffer.truncate(size);
        Ok(Some(buffer))
    }

    fn save(&mut self, key: StateKey, value: Option<&[u8]>) -> io::Result<()> {
        let (kind, id) = state_id(key);
        // SAFETY: The caller-supplied context and optional input bytes live through the callback.
        callback_result(unsafe {
            (self.put)(
                self.user,
                kind,
                id,
                value.is_some().into(),
                RtBytes::view(value.unwrap_or_default()),
            )
        })
    }
}

impl Host for CallbackHost {
    fn send_wire(&mut self, packet: WirePacket<'_>) -> io::Result<()> {
        let remote = RtEndpoint::from(packet.remote);
        // SAFETY: The endpoint and bytes are readable until the callback returns.
        callback_result(unsafe {
            (self.send)(
                self.user,
                packet.socket,
                &remote,
                RtBytes::view(packet.payload),
                packet.ttl,
            )
        })
    }

    fn deliver_frame(&mut self, network: u64, frame: EthernetFrame<'_>) {
        let frame = RtFrame::from(frame);
        // SAFETY: The frame and its bytes are readable until the callback returns.
        unsafe { (self.receive)(self.user, network, &frame) };
    }

    fn configure_port(
        &mut self,
        operation: PortOperation,
        config: NetworkConfig,
    ) -> io::Result<()> {
        let operation = match operation {
            PortOperation::Up => 1,
            PortOperation::Update => 2,
            PortOperation::Down => 3,
            PortOperation::Destroy => 4,
        };
        let snapshot = RtNetworkSnapshot::new(config);
        // SAFETY: The view and its backing storage live until the callback returns.
        callback_result(unsafe { (self.configure)(self.user, operation, snapshot.view()) })
    }

    fn on_event(&mut self, event: NodeEvent) {
        if let Some(callback) = self.event {
            let event = match event {
                NodeEvent::Up => 1,
                NodeEvent::Online => 2,
                NodeEvent::Offline => 3,
                NodeEvent::Down => 4,
                NodeEvent::IdentityCollision => 5,
            };
            // SAFETY: The registered context remains live through destruction.
            unsafe { callback(self.user, event) };
        }
    }

    fn allow_path(&mut self, peer: Option<NodeId>, socket: i64, remote: SocketAddr) -> bool {
        self.path_check.is_none_or(|callback| {
            // SAFETY: The endpoint is readable during the synchronous callback.
            unsafe {
                callback(
                    self.user,
                    peer.map_or(0, NodeId::as_u64),
                    socket,
                    &remote.into(),
                ) != 0
            }
        })
    }

    fn path_hint(&mut self, peer: NodeId, family: PathFamily) -> Option<SocketAddr> {
        let callback = self.path_lookup?;
        let mut output = RtEndpoint::default();
        let family_code = match family {
            PathFamily::Any => 0,
            PathFamily::Ipv4 => 4,
            PathFamily::Ipv6 => 6,
        };
        // SAFETY: The callback receives writable temporary endpoint storage.
        if unsafe { callback(self.user, peer.as_u64(), family_code, &mut output) } == 0 {
            return None;
        }
        output
            .socket()
            .ok()
            .filter(|address| family.accepts(*address))
    }

    fn on_user_message(&mut self, message: UserMessage<'_>) {
        if let Some(callback) = self.receive_user_message {
            // SAFETY: The message bytes remain readable through the callback.
            unsafe {
                callback(
                    self.user,
                    message.origin.as_u64(),
                    message.type_id,
                    RtBytes::view(message.payload),
                )
            };
        }
    }
}
