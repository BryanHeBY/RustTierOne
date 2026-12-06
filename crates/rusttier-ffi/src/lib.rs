//! Public C ABI for embedding the RustTier node and its packet runtime.
//!
//! The C header is the interface contract. This crate owns the ABI and adapts
//! its callbacks to the existing Rust SDK.

#![allow(non_snake_case, reason = "Match the public RustTier C symbol names")]

mod callbacks;
mod moon_paths;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod runtime;
mod snapshots;
mod types;

use std::cell::RefCell;
use std::ffi::c_void;
use std::mem::offset_of;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::thread::{self, ThreadId};
use std::{ptr, slice};

use rusttier::{Node, NodeOptions};

use callbacks::{CallbackStore, RtNodeCallbacks, read_callbacks};
use moon_paths::RtMoonEndpointCandidate;
use snapshots::{
    PeerSnapshot, RtNetworkList, RtNetworkSnapshot, RtPeerList, RtPeerNetworkIpList,
    RtStatusSnapshot,
};
use types::{
    BUSY, HALTED, INTERNAL_ERROR, INVALID_ARGUMENT, NOT_FOUND, OK, RtBytes, RtEndpoint, RtFrame,
    RtResult, WRONG_THREAD, error_code, sized_field,
};

const ABI_VERSION: u32 = 0x0001_0009;

#[repr(C)]
pub struct RtNodeConfig {
    struct_size: usize,
    flags: u32,
}

type CoreNode = Node<CallbackStore>;

pub struct RtNode {
    owner: ThreadId,
    node: RefCell<Option<CoreNode>>,
}

fn boundary(call: impl FnOnce() -> Result<(), RtResult>) -> RtResult {
    match catch_unwind(AssertUnwindSafe(call)) {
        Ok(Ok(())) => OK,
        Ok(Err(error)) => error,
        Err(panic) => {
            // A custom panic payload could itself panic when dropped.
            std::mem::forget(panic);
            INTERNAL_ERROR
        }
    }
}

/// The raw pointer must be null or a live handle. The caller serializes deletion.
unsafe fn check_owner(handle: *mut RtNode) -> Result<(), RtResult> {
    if handle.is_null() {
        return Err(INVALID_ARGUMENT);
    }
    // SAFETY: Read only the immutable owner field, even on a foreign thread.
    if unsafe { (&raw const (*handle).owner).read() } != thread::current().id() {
        return Err(WRONG_THREAD);
    }
    Ok(())
}

/// The raw pointer must be null or a live handle for the entire call.
unsafe fn call_node(
    handle: *mut RtNode,
    call: impl FnOnce(&mut CoreNode) -> Result<(), RtResult>,
) -> RtResult {
    boundary(|| {
        // SAFETY: The caller supplies a live handle and serializes its destruction.
        unsafe { check_owner(handle)? };
        // SAFETY: Only the owner thread accesses the RefCell. A callback attempting
        // to reenter the node fails the borrow check before obtaining a reference.
        let mut node = unsafe { &*handle }
            .node
            .try_borrow_mut()
            .map_err(|_| BUSY)?;
        call(node.as_mut().ok_or(HALTED)?)
    })
}

/// The raw arguments must satisfy the handle and output contracts of the C header.
unsafe fn query<T>(
    node: *mut RtNode,
    output: *mut *mut T,
    read: impl FnOnce(&mut CoreNode) -> Result<T, RtResult>,
) -> RtResult {
    if output.is_null() {
        return INVALID_ARGUMENT;
    }
    // SAFETY: The caller provides writable storage for a pointer.
    unsafe { output.write(ptr::null_mut()) };
    // SAFETY: The caller provides a live handle and keeps the output writable.
    unsafe {
        call_node(node, |node| {
            output.write(Box::into_raw(Box::new(read(node)?)));
            Ok(())
        })
    }
}

#[unsafe(no_mangle)]
extern "C" fn RT_abiVersion() -> u32 {
    ABI_VERSION
}

#[repr(C)]
pub struct RtVersion {
    major: i32,
    minor: i32,
    patch: i32,
}

#[unsafe(no_mangle)]
extern "C" fn RT_coreVersion() -> RtVersion {
    let (major, minor, patch) = rusttier::core_version();
    RtVersion {
        major,
        minor,
        patch,
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Node_new(
    output: *mut *mut RtNode,
    config: *const RtNodeConfig,
    user: *mut c_void,
    callbacks: *const RtNodeCallbacks,
    now_ms: i64,
) -> RtResult {
    if output.is_null() {
        return INVALID_ARGUMENT;
    }
    // SAFETY: The caller supplies writable output storage separate from the inputs.
    unsafe { output.write(ptr::null_mut()) };
    boundary(|| {
        let flags = if config.is_null() {
            0
        } else {
            // SAFETY: A non-null config starts with an initialized size_t.
            let size = unsafe { config.cast::<usize>().read_unaligned() };
            // SAFETY: The caller supplies the actual config size and initialized flags.
            unsafe { sized_field::<u32>(config.cast(), size, offset_of!(RtNodeConfig, flags)) }
                .ok_or(INVALID_ARGUMENT)?
        };
        if flags & !3 != 0 {
            return Err(INVALID_ARGUMENT);
        }
        let options = NodeOptions {
            encrypted_hello: flags & 1 != 0,
            low_bandwidth_mode: flags & 2 != 0,
            ..NodeOptions::default()
        };
        // SAFETY: The caller supplies the initialized callback prefix and stable user context.
        let (store, host) = unsafe { read_callbacks(callbacks, user) }.ok_or(INVALID_ARGUMENT)?;
        let node = Node::with_host(store, host, options, now_ms).map_err(error_code)?;
        let handle = Box::new(RtNode {
            owner: thread::current().id(),
            node: RefCell::new(Some(node)),
        });
        // SAFETY: The caller keeps the output pointer writable until this call returns.
        unsafe { output.write(Box::into_raw(handle)) };
        Ok(())
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Node_delete(handle: *mut RtNode) -> RtResult {
    if handle.is_null() {
        return OK;
    }
    boundary(|| {
        // SAFETY: The caller supplies a live handle and serializes its destruction.
        unsafe { check_owner(handle)? };
        {
            // Keep the borrow and allocation live while destruction calls the host.
            // Reentrant delete or queries receive BUSY while the callbacks are running.
            // SAFETY: Only the owner thread accesses the RefCell.
            let mut slot = unsafe { &*handle }
                .node
                .try_borrow_mut()
                .map_err(|_| BUSY)?;
            drop(slot.take());
        }
        // SAFETY: The owner has retired the node and transfers its allocation exactly once.
        drop(unsafe { Box::from_raw(handle) });
        Ok(())
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Node_join(node: *mut RtNode, network: u64) -> RtResult {
    // SAFETY: The caller guarantees the lifetime of the node.
    unsafe { call_node(node, |node| node.join(network).map_err(error_code)) }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Node_leave(node: *mut RtNode, network: u64) -> RtResult {
    // SAFETY: The caller guarantees the lifetime of the node.
    unsafe { call_node(node, |node| node.leave(network).map_err(error_code)) }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Node_setNetworkEnabled(
    node: *mut RtNode,
    network: u64,
    enabled: u8,
) -> RtResult {
    if enabled > 1 {
        return INVALID_ARGUMENT;
    }
    // SAFETY: The caller supplies a live node on its owner thread.
    unsafe {
        call_node(node, |node| {
            if node.network_enabled(network).map_err(error_code)?.is_none() {
                return Err(NOT_FOUND);
            }
            node.set_network_enabled(network, enabled != 0)
                .map_err(error_code)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Node_getNetworkEnabled(
    node: *mut RtNode,
    network: u64,
    enabled: *mut u8,
) -> RtResult {
    if enabled.is_null() {
        return INVALID_ARGUMENT;
    }
    // SAFETY: The caller supplies a live node and writable output storage.
    unsafe {
        call_node(node, |node| {
            let state = node
                .network_enabled(network)
                .map_err(error_code)?
                .ok_or(NOT_FOUND)?;
            enabled.write(u8::from(state));
            Ok(())
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Node_processBackgroundTasks(
    node: *mut RtNode,
    now_ms: i64,
    next_deadline_ms: *mut i64,
) -> RtResult {
    if next_deadline_ms.is_null() {
        return INVALID_ARGUMENT;
    }
    // SAFETY: The caller supplies a live node and writable deadline storage.
    unsafe {
        call_node(node, |node| {
            next_deadline_ms.write(node.background_tasks(now_ms).map_err(error_code)?);
            Ok(())
        })
    }
}

/// Keep the caller's previous deadline if the native packet path leaves it alone.
unsafe fn process_packet(
    node: *mut RtNode,
    next_deadline_ms: *mut i64,
    call: impl FnOnce(&mut CoreNode, &mut i64) -> Result<(), RtResult>,
) -> RtResult {
    if next_deadline_ms.is_null() {
        return INVALID_ARGUMENT;
    }
    // SAFETY: The caller supplies a live node and an initialized, writable deadline.
    unsafe {
        call_node(node, |node| {
            let mut deadline = next_deadline_ms.read();
            call(node, &mut deadline)?;
            next_deadline_ms.write(deadline);
            Ok(())
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Node_processWirePacket(
    node: *mut RtNode,
    now_ms: i64,
    socket: i64,
    remote: *const RtEndpoint,
    packet: RtBytes,
    next_deadline_ms: *mut i64,
) -> RtResult {
    // SAFETY: Input pointers are readable and remain live throughout packet processing.
    unsafe {
        process_packet(node, next_deadline_ms, |node, deadline| {
            let remote = remote.as_ref().ok_or(INVALID_ARGUMENT)?.socket()?;
            node.receive_wire(now_ms, socket, remote, packet.packet()?, deadline)
                .map_err(error_code)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Node_processVirtualNetworkFrame(
    node: *mut RtNode,
    now_ms: i64,
    network: u64,
    frame: *const RtFrame,
    next_deadline_ms: *mut i64,
) -> RtResult {
    // SAFETY: Input pointers are readable and remain live throughout frame processing.
    unsafe {
        process_packet(node, next_deadline_ms, |node, deadline| {
            let frame = frame.as_ref().ok_or(INVALID_ARGUMENT)?.ethernet()?;
            node.send_frame(now_ms, network, frame, deadline)
                .map_err(error_code)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Node_status(
    node: *mut RtNode,
    output: *mut *mut RtStatusSnapshot,
) -> RtResult {
    // SAFETY: The caller supplies a live node and writable output.
    unsafe {
        query(node, output, |node| {
            Ok(RtStatusSnapshot::new(node.status()))
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Node_address(node: *mut RtNode, output: *mut u64) -> RtResult {
    if output.is_null() {
        return INVALID_ARGUMENT;
    }
    // SAFETY: The caller supplies a live node and writable address storage.
    unsafe {
        call_node(node, |node| {
            output.write(node.id().as_u64());
            Ok(())
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Node_networkConfig(
    node: *mut RtNode,
    network: u64,
    output: *mut *mut RtNetworkSnapshot,
) -> RtResult {
    // SAFETY: The caller supplies a live node and writable output.
    unsafe {
        query(node, output, |node| {
            node.network(network)
                .map(RtNetworkSnapshot::new)
                .ok_or(NOT_FOUND)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Node_networks(
    node: *mut RtNode,
    output: *mut *mut RtNetworkList,
) -> RtResult {
    // SAFETY: The caller supplies a live node and writable output.
    unsafe {
        query(node, output, |node| {
            let configs = node.networks().map_err(error_code)?;
            Ok(RtNetworkList(
                configs.into_iter().map(RtNetworkSnapshot::new).collect(),
            ))
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Node_peers(node: *mut RtNode, output: *mut *mut RtPeerList) -> RtResult {
    // SAFETY: The caller supplies a live node and writable output.
    unsafe {
        query(node, output, |node| {
            let peers = node.peers().map_err(error_code)?;
            Ok(RtPeerList(
                peers.into_iter().map(PeerSnapshot::new).collect(),
            ))
        })
    }
}

/// Read a caller-owned array of valid, nonzero peer IDs.
unsafe fn read_peer_ids<'a>(peers: *const u64, count: usize) -> Result<&'a [u64], RtResult> {
    // SAFETY: The caller supplies the array and guarantees its lifetime.
    let peers = unsafe { read_array(peers, count)? };
    if peers.iter().any(|peer| *peer == 0 || *peer >> 40 != 0) {
        return Err(INVALID_ARGUMENT);
    }
    Ok(peers)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Node_peerNetworkIps(
    node: *mut RtNode,
    peers: *const u64,
    count: usize,
    output: *mut *mut RtPeerNetworkIpList,
) -> RtResult {
    // SAFETY: The node and peer array are live and the output is writable.
    unsafe {
        query(node, output, |node| {
            node.peer_network_ips(read_peer_ids(peers, count)?)
                .map(RtPeerNetworkIpList::from)
                .map_err(error_code)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Node_requestPeerNetworkCredentials(
    node: *mut RtNode,
    peer: u64,
    network: u64,
) -> RtResult {
    if peer == 0 || peer >> 40 != 0 || network == 0 {
        return INVALID_ARGUMENT;
    }
    // SAFETY: The caller keeps the node live and calls from its owner thread.
    unsafe {
        call_node(node, |node| {
            node.request_peer_network_credentials(peer, network)
                .map_err(error_code)?
                .then_some(())
                .ok_or(NOT_FOUND)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Node_orbit(node: *mut RtNode, world: u64, seed: u64) -> RtResult {
    // SAFETY: The caller guarantees the lifetime of the node.
    unsafe {
        call_node(node, |node| {
            node.orbit(world, (seed != 0).then_some(seed))
                .map_err(error_code)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Node_deorbit(node: *mut RtNode, world: u64) -> RtResult {
    // SAFETY: The caller guarantees the lifetime of the node.
    unsafe { call_node(node, |node| node.deorbit(world).map_err(error_code)) }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Node_installMoon(
    node: *mut RtNode,
    world: u64,
    encoded: RtBytes,
) -> RtResult {
    // SAFETY: The caller supplies a live node and readable world definition.
    unsafe {
        call_node(node, |node| {
            node.install_moon(world, encoded.packet()?)
                .map_err(error_code)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Node_replaceMoonEndpoints(
    node: *mut RtNode,
    endpoints: *const RtMoonEndpointCandidate,
    count: usize,
) -> RtResult {
    // SAFETY: The caller supplies a live node and readable input span.
    unsafe {
        call_node(node, |node| {
            node.replace_moon_endpoints(&moon_paths::read(endpoints, count)?)
                .map_err(error_code)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Node_refreshMoonEndpoint(
    node: *mut RtNode,
    endpoint: *const RtMoonEndpointCandidate,
) -> RtResult {
    // SAFETY: The caller supplies a live node and readable endpoint.
    unsafe {
        call_node(node, |node| {
            let path = endpoint.as_ref().ok_or(INVALID_ARGUMENT)?.path()?;
            node.probe_moon_endpoint(path).map_err(error_code)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Node_probeMoonEndpoint(
    node: *mut RtNode,
    world: u64,
    root: u64,
    socket: i64,
    remote: *const RtEndpoint,
    ticket: *mut u64,
) -> RtResult {
    if ticket.is_null() {
        return INVALID_ARGUMENT;
    }
    // SAFETY: The caller supplies a live node and the documented endpoint and ticket pointers.
    unsafe {
        call_node(node, |node| {
            let address = remote.as_ref().ok_or(INVALID_ARGUMENT)?.socket()?;
            let target = if socket == -1 {
                rusttier::ResolvedMoonEndpoint::udp(world, root, address)
            } else {
                rusttier::ResolvedMoonEndpoint::stream(world, root, address, socket)
                    .ok_or(INVALID_ARGUMENT)?
            };
            let id = node
                .start_moon_diagnostic(target)
                .map_err(error_code)?
                .ok_or(NOT_FOUND)?;
            ticket.write(id);
            Ok(())
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Node_moonProbeResult(
    node: *mut RtNode,
    ticket: u64,
    elapsed_ms: *mut u64,
) -> RtResult {
    if elapsed_ms.is_null() {
        return INVALID_ARGUMENT;
    }
    // SAFETY: The caller supplies a live node and a writable result pointer.
    unsafe {
        call_node(node, |node| {
            elapsed_ms.write(node.moon_diagnostic_latency(ticket).ok_or(NOT_FOUND)?);
            Ok(())
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Node_requestNetworkConfiguration(
    node: *mut RtNode,
    network: u64,
) -> RtResult {
    // SAFETY: The caller guarantees the lifetime of the node.
    unsafe {
        call_node(node, |node| {
            node.request_network_configuration(network)
                .map_err(error_code)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Node_sendUserMessage(
    node: *mut RtNode,
    destination: u64,
    message_type: u64,
    message: RtBytes,
) -> RtResult {
    // SAFETY: The caller supplies a live node and readable message payload.
    unsafe {
        call_node(node, |node| {
            node.send_user_message(destination, message_type, message.packet()?)
                .map_err(error_code)
        })
    }
}

/// A nonempty input must be readable for the entire call.
unsafe fn read_array<'a, T>(array: *const T, count: usize) -> Result<&'a [T], RtResult> {
    if count == 0 {
        return Ok(&[]);
    }
    if array.is_null() || count > (isize::MAX as usize) / size_of::<T>() {
        return Err(INVALID_ARGUMENT);
    }
    // SAFETY: The caller guarantees the readable array and its use within the ABI call.
    Ok(unsafe { slice::from_raw_parts(array, count) })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Node_setLocalEndpoints(
    node: *mut RtNode,
    endpoints: *const RtEndpoint,
    count: usize,
) -> RtResult {
    // SAFETY: The node and endpoint array are live throughout this call.
    unsafe {
        call_node(node, |node| {
            let endpoints = read_array(endpoints, count)?
                .iter()
                .copied()
                .map(RtEndpoint::socket)
                .collect::<Result<Vec<_>, _>>()?;
            node.set_local_endpoints(&endpoints).map_err(error_code)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Node_retireLocalSockets(
    node: *mut RtNode,
    sockets: *const i64,
    count: usize,
    now_ms: i64,
) -> RtResult {
    // SAFETY: The node and socket ID array are live throughout this call.
    unsafe {
        call_node(node, |node| {
            node.retire_local_sockets(read_array(sockets, count)?, now_ms)
                .map_err(error_code)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Node_multicastSubscribe(
    node: *mut RtNode,
    network: u64,
    mac: *const [u8; 6],
    adi: u32,
) -> RtResult {
    // SAFETY: The caller supplies a live node and six readable MAC bytes.
    unsafe {
        call_node(node, |node| {
            node.subscribe_multicast(network, *mac.as_ref().ok_or(INVALID_ARGUMENT)?, adi)
                .map_err(error_code)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Node_multicastUnsubscribe(
    node: *mut RtNode,
    network: u64,
    mac: *const [u8; 6],
    adi: u32,
) -> RtResult {
    // SAFETY: The caller supplies a live node and six readable MAC bytes.
    unsafe {
        call_node(node, |node| {
            node.unsubscribe_multicast(network, *mac.as_ref().ok_or(INVALID_ARGUMENT)?, adi)
                .map_err(error_code)
        })
    }
}
