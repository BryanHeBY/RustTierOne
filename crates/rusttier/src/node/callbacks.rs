//! Native callbacks that translate between ZeroTier's C ABI and the Rust host.
//!
//! The node keeps this context boxed until deletion. Borrowed native buffers
//! live for the duration of the callback. The context captures storage errors
//! and panics so the owner can report them after the native call returns.

use std::ffi::{CStr, c_char, c_int, c_uint, c_void};
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::slice;

use rusttier_sys as ffi;

use crate::host::decode_mac;
use crate::{
    DirectUserMessage, DirectUserMessagePath, Error, EthernetFrame, Host, NetworkConfig, NodeEvent,
    NodeId, PathFamily, PortOperation, RemoteTrace, StateKey, StateStore, UserMessage, WirePacket,
    net,
};

pub(super) struct Callbacks<S> {
    pub(super) store: S,
    pub(super) host: Box<dyn Host>,
    pub(super) error: Option<Error>,
    pub(super) halted: bool,
}

impl<S: StateStore> Callbacks<S> {
    pub(super) fn new(store: S, host: impl Host + 'static) -> Self {
        Self {
            store,
            host: Box::new(host),
            error: None,
            halted: false,
        }
    }

    pub(super) fn vtable() -> ffi::ZT_Node_Callbacks {
        ffi::ZT_Node_Callbacks {
            version: 0,
            statePutFunction: Some(state_put::<S>),
            stateGetFunction: Some(state_get::<S>),
            wirePacketSendFunction: Some(send_wire::<S>),
            virtualNetworkFrameFunction: Some(deliver_frame::<S>),
            virtualNetworkConfigFunction: Some(configure_port::<S>),
            eventCallback: Some(report_event::<S>),
            pathCheckFunction: Some(check_path::<S>),
            pathLookupFunction: Some(lookup_path::<S>),
        }
    }

    /// Run a storage callback and remember the first failure for the caller.
    /// A failed identity load must not lead to replacing the stored identity.
    fn state<T>(&mut self, operation: impl FnOnce(&mut S) -> io::Result<T>) -> Option<T> {
        let result = self.guard(|callbacks| operation(&mut callbacks.store))?;
        match result {
            Ok(value) => Some(value),
            Err(error) => {
                self.fail(Error::State(error));
                None
            }
        }
    }

    fn guard<T>(&mut self, operation: impl FnOnce(&mut Self) -> T) -> Option<T> {
        if self.halted {
            return None;
        }
        match catch_unwind(AssertUnwindSafe(|| operation(self))) {
            Ok(value) => Some(value),
            Err(payload) => {
                self.fail(Error::HostPanicked);
                // An exotic panic payload can itself panic on drop. The
                // callback ABI cannot unwind, so retain it on this path.
                std::mem::forget(payload);
                None
            }
        }
    }

    fn fail(&mut self, error: Error) {
        self.halted = true;
        self.error = Some(error);
    }
}

unsafe extern "C" fn state_get<S: StateStore>(
    _node: *mut ffi::ZT_Node,
    user: *mut c_void,
    _thread: *mut c_void,
    kind: ffi::ZT_StateObjectType,
    ids: *const u64,
    output: *mut c_void,
    capacity: c_uint,
) -> c_int {
    // SAFETY: The ABI supplies a live user context and two object IDs. The
    // caller serializes node operations and callbacks.
    let (state, id) = unsafe { (&mut *user.cast::<Callbacks<S>>(), ids.read()) };
    let Some(key) = StateKey::from_native(kind, id) else {
        return -1;
    };
    let capacity = capacity as usize;
    // The original host reads cache objects up to the native buffer size.
    // Read one extra byte for the private identity so a truncated key fails.
    let limit = capacity.saturating_add(usize::from(key == StateKey::IdentitySecret));
    state
        .state(|store| {
            let Some(bytes) = store.load_prefix(key, limit)? else {
                return Ok(-1);
            };
            if bytes.len() > capacity {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("saved {key:?} exceeds the native buffer"),
                ));
            }
            let size = c_int::try_from(bytes.len()).map_err(io::Error::other)?;
            if !bytes.is_empty() {
                // SAFETY: The callback's output has capacity bytes. The
                // Vec is separately owned by the host for this invocation.
                unsafe {
                    ptr::copy_nonoverlapping(bytes.as_ptr(), output.cast::<u8>(), bytes.len())
                };
            }
            Ok(size)
        })
        .unwrap_or(-1)
}

unsafe extern "C" fn state_put<S: StateStore>(
    _node: *mut ffi::ZT_Node,
    user: *mut c_void,
    _thread: *mut c_void,
    kind: ffi::ZT_StateObjectType,
    ids: *const u64,
    input: *const c_void,
    len: c_int,
) {
    // SAFETY: The callback ABI has the same user context and ID lifetime as
    // state_get. Any input buffer is live for this call.
    let (state, id) = unsafe { (&mut *user.cast::<Callbacks<S>>(), ids.read()) };
    let Some(key) = StateKey::from_native(kind, id) else {
        return;
    };
    state.state(|store| {
        let value = match len {
            -1 => None,
            0 => Some(&[][..]),
            1.. => {
                // SAFETY: The native caller provides len readable bytes.
                Some(unsafe { slice::from_raw_parts(input.cast::<u8>(), len as usize) })
            }
            _ => return Err(io::Error::other("invalid native state length")),
        };
        store.save(key, value)
    });
}

unsafe extern "C" fn send_wire<S: StateStore>(
    _: *mut ffi::ZT_Node,
    user: *mut c_void,
    _: *mut c_void,
    socket: i64,
    remote: *const ffi::sockaddr_storage,
    data: *const c_void,
    length: c_uint,
    ttl: c_uint,
) -> c_int {
    // SAFETY: The native callback supplies the live context and an address.
    let (callbacks, remote) = unsafe { (&mut *user.cast::<Callbacks<S>>(), &*remote) };
    let Some(remote) = net::from_native(remote) else {
        return -libc::EAFNOSUPPORT;
    };
    callbacks
        .guard(|callbacks| {
            // SAFETY: The callback payload is readable until it returns.
            let payload = unsafe { payload(data, length) };
            callbacks.host.send_wire(WirePacket {
                socket,
                remote,
                ttl,
                payload,
            })
        })
        .map_or(-libc::EIO, native_result)
}

unsafe extern "C" fn check_path<S: StateStore>(
    _: *mut ffi::ZT_Node,
    user: *mut c_void,
    _: *mut c_void,
    peer: u64,
    socket: i64,
    remote: *const ffi::sockaddr_storage,
) -> c_int {
    // SAFETY: The core passes the node's live context and a readable address.
    let (callbacks, remote) = unsafe { (&mut *user.cast::<Callbacks<S>>(), &*remote) };
    let Some(remote) = net::from_native(remote) else {
        return 0;
    };
    let peer = (peer != 0).then_some(NodeId(peer));
    callbacks
        .guard(|callbacks| callbacks.host.allow_path(peer, socket, remote))
        .map_or(0, c_int::from)
}

unsafe extern "C" fn lookup_path<S: StateStore>(
    _: *mut ffi::ZT_Node,
    user: *mut c_void,
    _: *mut c_void,
    peer: u64,
    family: c_int,
    output: *mut ffi::sockaddr_storage,
) -> c_int {
    let family = match family {
        -1 => PathFamily::Any,
        family if family == i32::from(socket2::Domain::IPV4) => PathFamily::Ipv4,
        family if family == i32::from(socket2::Domain::IPV6) => PathFamily::Ipv6,
        _ => return 0,
    };
    // SAFETY: The core passes the node's live context and writable storage.
    let callbacks = unsafe { &mut *user.cast::<Callbacks<S>>() };
    let address = callbacks
        .guard(|callbacks| callbacks.host.path_hint(NodeId(peer), family))
        .flatten();
    let Some(address) = address.filter(|&address| family.accepts(address)) else {
        return 0;
    };
    unsafe { output.write(net::to_native(address)) };
    1
}

pub(super) unsafe extern "C" fn socket_info<S: StateStore>(
    user: *mut c_void,
    socket: u64,
    name: *mut c_char,
    port: *mut u16,
) -> c_int {
    // SAFETY: The native callback supplies the live context and writable output.
    let callbacks = unsafe { &mut *user.cast::<Callbacks<S>>() };
    let Some(info) = callbacks
        .guard(|callbacks| callbacks.host.socket_info(socket))
        .flatten()
    else {
        return 0;
    };
    let name_bytes = info.interface.as_bytes();
    if name_bytes.is_empty()
        || name_bytes.len() >= ffi::ZT_MAX_PHYSIFNAME as usize
        || name_bytes.contains(&0)
    {
        return 0;
    }
    unsafe {
        ptr::copy_nonoverlapping(name_bytes.as_ptr(), name.cast::<u8>(), name_bytes.len());
        name.add(name_bytes.len()).write(0);
        port.write(info.local_port);
    }
    1
}

unsafe extern "C" fn configure_port<S: StateStore>(
    _: *mut ffi::ZT_Node,
    user: *mut c_void,
    _: *mut c_void,
    _: u64,
    _: *mut *mut c_void,
    operation: ffi::ZT_VirtualNetworkConfigOperation,
    config: *const ffi::ZT_VirtualNetworkConfig,
) -> c_int {
    let operation = match operation {
        ffi::ZT_VIRTUAL_NETWORK_CONFIG_OPERATION_UP => PortOperation::Up,
        ffi::ZT_VIRTUAL_NETWORK_CONFIG_OPERATION_CONFIG_UPDATE => PortOperation::Update,
        ffi::ZT_VIRTUAL_NETWORK_CONFIG_OPERATION_DOWN => PortOperation::Down,
        ffi::ZT_VIRTUAL_NETWORK_CONFIG_OPERATION_DESTROY => PortOperation::Destroy,
        _ => return -libc::EINVAL,
    };
    // SAFETY: All port operations supply a configuration valid until return.
    let (callbacks, config) = unsafe { (&mut *user.cast::<Callbacks<S>>(), &*config) };
    callbacks
        .guard(|callbacks| {
            callbacks
                .host
                .configure_port(operation, NetworkConfig::from_native(config))
        })
        .map_or(-libc::EIO, native_result)
}

unsafe extern "C" fn deliver_frame<S: StateStore>(
    _: *mut ffi::ZT_Node,
    user: *mut c_void,
    _: *mut c_void,
    network: u64,
    _: *mut *mut c_void,
    source: u64,
    destination: u64,
    ether_type: c_uint,
    vlan_id: c_uint,
    data: *const c_void,
    length: c_uint,
) {
    // SAFETY: The callback is synchronous with a live, exclusive context.
    let callbacks = unsafe { &mut *user.cast::<Callbacks<S>>() };
    callbacks.guard(|callbacks| {
        // SAFETY: Ethernet bytes are readable for the callback duration.
        let payload = unsafe { payload(data, length) };
        callbacks.host.deliver_frame(
            network,
            EthernetFrame {
                source: decode_mac(source),
                destination: decode_mac(destination),
                ether_type: ether_type as u16,
                vlan_id: vlan_id as u16,
                payload,
            },
        )
    });
}

#[cfg(feature = "hosted-sdk")]
pub(super) unsafe extern "C" fn deliver_owned_ip<S: StateStore>(
    user: *mut c_void,
    permit: *const c_void,
    metadata: *const ffi::ZT_RustTier_OwnedIpMetadata,
    data: *const u8,
    length: c_uint,
) -> c_int {
    if user.is_null() {
        return 0;
    }
    // SAFETY: The callback is synchronous with a live, exclusive context.
    let callbacks = unsafe { &mut *user.cast::<Callbacks<S>>() };
    callbacks
        .guard(|callbacks| {
            // SAFETY: Permit, metadata, and bytes belong to this synchronous native call.
            let Some(frame) = (unsafe {
                crate::OwnedIpFrame::from_callback(permit, metadata, data, length as usize)
            }) else {
                return false;
            };
            callbacks.host.deliver_owned_ip(frame)
        })
        .map_or(0, c_int::from)
}

unsafe extern "C" fn report_event<S: StateStore>(
    _: *mut ffi::ZT_Node,
    user: *mut c_void,
    _: *mut c_void,
    event: ffi::ZT_Event,
    metadata: *const c_void,
) {
    // SAFETY: The user pointer owns the callback context until node deletion.
    let callbacks = unsafe { &mut *user.cast::<Callbacks<S>>() };
    callbacks.guard(|callbacks| match event {
        ffi::ZT_EVENT_RUSTTIER_DIRECT_USER_MESSAGE if !metadata.is_null() => {
            // SAFETY: The native event holds the exact path and borrowed message bytes.
            let event = unsafe { &*metadata.cast::<ffi::ZT_RustTier_DirectUserMessage>() };
            if let Some(remote) = net::from_native(&event.address) {
                callbacks.host.on_direct_user_message(DirectUserMessage {
                    path: DirectUserMessagePath {
                        origin: NodeId(event.message.origin),
                        socket: event.socket,
                        remote,
                    },
                    payload: unsafe { payload(event.message.data, event.message.length) },
                });
            }
        }
        ffi::ZT_EVENT_RUSTTIER_DIRECT_DATAGRAM if !metadata.is_null() => {
            // SAFETY: The address, bytes and writable result live throughout this native call.
            let event = unsafe { &*metadata.cast::<ffi::ZT_RustTier_DirectDatagram>() };
            if !event.accepted.is_null()
                && let Some(remote) = net::from_native(&event.address)
            {
                let accepted = match callbacks.host.send_direct_wire(WirePacket {
                    socket: event.socket,
                    remote,
                    ttl: 0,
                    payload: unsafe { payload(event.data, event.length) },
                }) {
                    Ok(()) => 1,
                    #[cfg(feature = "moon-endpoints")]
                    Err(error)
                        if event.socket >= crate::moon_tcp::FIRST_STREAM_SOCKET
                            && matches!(
                                error.kind(),
                                io::ErrorKind::NotConnected | io::ErrorKind::BrokenPipe
                            ) =>
                    {
                        -2
                    }
                    Err(_) => 0,
                };
                unsafe { *event.accepted = accepted };
            }
        }
        ffi::ZT_EVENT_USER_MESSAGE if !metadata.is_null() => {
            // SAFETY: This event carries a ZT_UserMessage and readable bytes for this callback.
            unsafe {
                let message = &*metadata.cast::<ffi::ZT_UserMessage>();
                callbacks.host.on_user_message(UserMessage {
                    origin: NodeId(message.origin),
                    type_id: message.typeId,
                    payload: payload(message.data, message.length),
                });
            }
        }
        ffi::ZT_EVENT_TRACE if !metadata.is_null() => {
            // SAFETY: The native trace supplies a NUL-terminated message for this call.
            callbacks
                .host
                .on_trace(unsafe { CStr::from_ptr(metadata.cast()) });
        }
        ffi::ZT_EVENT_REMOTE_TRACE if !metadata.is_null() => {
            // SAFETY: This event carries a ZT_RemoteTrace whose payload lives through the callback.
            let trace = unsafe { &*metadata.cast::<ffi::ZT_RemoteTrace>() };
            if !trace.data.is_null() && (1..=ffi::ZT_MAX_REMOTE_TRACE_SIZE).contains(&trace.len) {
                callbacks.host.on_remote_trace(RemoteTrace {
                    origin: NodeId(trace.origin),
                    payload: unsafe { payload(trace.data.cast(), trace.len) },
                });
            }
        }
        code => {
            let event = match code {
                ffi::ZT_EVENT_UP => NodeEvent::Up,
                ffi::ZT_EVENT_ONLINE => NodeEvent::Online,
                ffi::ZT_EVENT_OFFLINE => NodeEvent::Offline,
                ffi::ZT_EVENT_DOWN => NodeEvent::Down,
                ffi::ZT_EVENT_FATAL_ERROR_IDENTITY_COLLISION => NodeEvent::IdentityCollision,
                _ => return,
            };
            callbacks.host.on_event(event);
            if matches!(event, NodeEvent::IdentityCollision) {
                callbacks.fail(Error::IdentityCollision);
            }
        }
    });
}

fn native_result(result: io::Result<()>) -> c_int {
    match result {
        Ok(()) => 0,
        Err(error) => -error
            .raw_os_error()
            .filter(|&code| code > 0)
            .unwrap_or(libc::EIO),
    }
}

unsafe fn payload<'a>(data: *const c_void, length: c_uint) -> &'a [u8] {
    if length == 0 {
        return &[];
    }
    // SAFETY: The caller guarantees length bytes for the returned lifetime.
    unsafe { slice::from_raw_parts(data.cast(), length as usize) }
}
