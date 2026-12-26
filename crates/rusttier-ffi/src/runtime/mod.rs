//! Adapt the Rust packet runtime to owned, C-compatible node and port handles.

mod moon;
mod peer_names;
mod port;
mod speed_test;
mod underlay;

use std::{
    io,
    path::PathBuf,
    ptr,
    sync::{Arc, Mutex, TryLockError},
    time::Duration,
};

use rusttier::{
    DirectoryStateStore, MoonTcpStreams, MoonTcpTransport, NodeHandle, NodeOptions, NodeRuntime,
    RuntimeError,
};
use serde_json::json;
use tokio::{runtime::Runtime, sync::watch};

use crate::snapshots::{
    PeerSnapshot, RtNetworkSnapshot, RtPeerList, RtPeerNetworkIpList, RtStatusSnapshot,
};
use crate::types::{
    BUSY, HALTED, INTERNAL_ERROR, INVALID_ARGUMENT, NOT_FOUND, OK, RtBytes, RtEndpoint, RtResult,
    STATE_ERROR, error_code,
};
use crate::{boundary, read_array};
use underlay::{Binding, PendingUdp, Underlay};

const WOULD_BLOCK: RtResult = -12;
const PORT_CLOSED: RtResult = -13;
const NOT_AUTHORIZED: RtResult = -14;
const TIMED_OUT: RtResult = -15;
const STALE_GENERATION: RtResult = -16;

struct Session {
    runtime: NodeRuntime,
    terminal: Option<RtResult>,
    stopping: bool,
    moon_paths: Arc<tokio::sync::Mutex<moon::RegisteredPaths>>,
}

pub struct RtRuntime {
    node: NodeHandle,
    session: Mutex<Session>,
    binding: watch::Sender<Arc<Binding>>,
    streams: MoonTcpStreams,
    executor: Arc<Runtime>,
}

pub struct RtBuffer(Vec<u8>);

fn io_status(error: io::Error) -> RtResult {
    match error.kind() {
        io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData => INVALID_ARGUMENT,
        io::ErrorKind::WouldBlock => WOULD_BLOCK,
        io::ErrorKind::BrokenPipe => PORT_CLOSED,
        io::ErrorKind::PermissionDenied => NOT_AUTHORIZED,
        io::ErrorKind::TimedOut => TIMED_OUT,
        _ => STATE_ERROR,
    }
}

fn runtime_status(error: RuntimeError) -> RtResult {
    match error {
        RuntimeError::Closed => HALTED,
        RuntimeError::PortClosed(_) => PORT_CLOSED,
        RuntimeError::PortInUse(_) => BUSY,
        RuntimeError::Node(error) => error_code(error),
        RuntimeError::Io(error) => io_status(error),
    }
}

fn lock_status<T>(error: TryLockError<T>) -> RtResult {
    match error {
        TryLockError::WouldBlock => BUSY,
        TryLockError::Poisoned(_) => INTERNAL_ERROR,
    }
}

impl Session {
    fn await_terminal(&mut self, executor: &Runtime, timeout: Option<Duration>) -> RtResult {
        if let Some(status) = self.terminal {
            return status;
        }
        let result = executor.block_on(async {
            let pending = self.runtime.wait_for_shutdown();
            match timeout {
                Some(timeout) => tokio::time::timeout(timeout, pending).await.ok(),
                None => Some(pending.await),
            }
        });
        let Some(result) = result else {
            return TIMED_OUT;
        };
        let status = result.map_or_else(runtime_status, |()| OK);
        self.terminal = Some(status);
        status
    }
}

/// The host keeps a non-null pointer valid for the entire call and serializes free.
unsafe fn with_runtime(
    handle: *const RtRuntime,
    call: impl FnOnce(&RtRuntime) -> Result<(), RtResult>,
) -> RtResult {
    boundary(|| {
        // SAFETY: The caller keeps a non-null handle live.
        call(unsafe { handle.as_ref() }.ok_or(INVALID_ARGUMENT)?)
    })
}

/// The caller supplies a writable output slot for the duration of the call.
unsafe fn query<T>(output: *mut *mut T, call: impl FnOnce() -> Result<T, RtResult>) -> RtResult {
    if output.is_null() {
        return INVALID_ARGUMENT;
    }
    // SAFETY: The output has writable storage.
    unsafe { output.write(ptr::null_mut()) };
    boundary(|| {
        let value = call()?;
        // SAFETY: The caller owns the output slot and receives the allocated value.
        unsafe { output.write(Box::into_raw(Box::new(value))) };
        Ok(())
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Runtime_new(directory: RtBytes, output: *mut *mut RtRuntime) -> RtResult {
    // SAFETY: The caller supplies writable output and a readable directory span.
    unsafe {
        query(output, || {
            let directory =
                std::str::from_utf8(directory.packet()?).map_err(|_| INVALID_ARGUMENT)?;
            if directory.is_empty() || directory.contains('\0') {
                return Err(INVALID_ARGUMENT);
            }
            let path = PathBuf::from(directory);
            if !path.is_absolute() {
                return Err(INVALID_ARGUMENT);
            }
            let store = DirectoryStateStore::open(path).map_err(io_status)?;
            let executor = Arc::new(
                tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .worker_threads(1)
                    .thread_name("rusttier-c-host")
                    .build()
                    .map_err(io_status)?,
            );
            let (binding, sockets) = watch::channel(Arc::new(Binding::offline(0)));
            let (transport, streams) = MoonTcpTransport::new(Underlay(sockets));
            let runtime = executor
                .block_on(NodeRuntime::start(store, transport, NodeOptions::default()))
                .map_err(runtime_status)?;
            let moon_paths = Arc::default();
            // Subscribe before exposing the handle. EOF can immediately follow the handshake.
            executor.spawn(moon::reap_streams(
                runtime.handle(),
                streams.clone(),
                streams.closed_streams(),
                Arc::clone(&moon_paths),
            ));
            Ok(RtRuntime {
                node: runtime.handle(),
                session: Mutex::new(Session {
                    runtime,
                    terminal: None,
                    stopping: false,
                    moon_paths,
                }),
                binding,
                streams,
                executor,
            })
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Runtime_updateUdp(
    handle: *const RtRuntime,
    fd: i32,
    generation: u64,
    endpoints: *const RtEndpoint,
    count: usize,
) -> RtResult {
    // SAFETY: The caller keeps the handle, descriptor and array valid.
    unsafe {
        with_runtime(handle, |host| {
            if generation == 0
                || generation >= (1 << 62)
                || fd < -1
                || count > 64
                || (fd == -1 && count != 0)
            {
                return Err(INVALID_ARGUMENT);
            }
            let generation = generation as i64;
            let session = host.session.try_lock().map_err(lock_status)?;
            if session.stopping || host.node.memberships().has_changed().is_err() {
                return Err(HALTED);
            }
            if generation <= host.binding.borrow().generation {
                return Err(STALE_GENERATION);
            }
            let mut endpoints: Vec<_> = read_array(endpoints, count)?
                .iter()
                .map(|endpoint| endpoint.socket())
                .collect::<Result<_, _>>()?;
            let next = if fd == -1 {
                Binding::offline(generation)
            } else {
                let pending = PendingUdp::from_fd(fd).map_err(io_status)?;
                let local = pending.local;
                if endpoints.is_empty() {
                    endpoints.push(local);
                }
                if endpoints
                    .iter()
                    .any(|endpoint| endpoint.port() != local.port())
                {
                    return Err(INVALID_ARGUMENT);
                }
                let _enter = host.executor.enter();
                pending.register(generation).map_err(io_status)?
            };
            // Withdraw the previous network's DNS answers before making the new socket usable.
            let mut paths = session.moon_paths.blocking_lock();
            host.executor
                .block_on(host.node.replace_moon_endpoints(Vec::new()))
                .map_err(runtime_status)?;
            let mut retired = paths.clear();
            for &socket in &retired {
                host.streams.close(socket);
            }
            let previous = host.binding.send_replace(Arc::new(next)).generation;
            retired.extend((previous > 0).then_some(previous));
            host.executor
                .block_on(host.node.update_wire_endpoints(endpoints, retired))
                .map_err(runtime_status)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Runtime_requestStop(handle: *const RtRuntime) -> RtResult {
    // SAFETY: The caller keeps the handle live.
    unsafe {
        with_runtime(handle, |host| {
            let mut session = host.session.try_lock().map_err(lock_status)?;
            session.stopping = true;
            session.runtime.request_shutdown();
            Ok(())
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Runtime_waitStopped(handle: *const RtRuntime, timeout_ms: u32) -> RtResult {
    // SAFETY: The caller keeps the handle live for the wait.
    unsafe {
        with_runtime(handle, |host| {
            let status = host
                .session
                .try_lock()
                .map_err(lock_status)?
                .await_terminal(
                    &host.executor,
                    Some(Duration::from_millis(timeout_ms.into())),
                );
            if status != TIMED_OUT && status != BUSY {
                let generation = host.binding.borrow().generation;
                host.binding
                    .send_replace(Arc::new(Binding::offline(generation)));
            }
            (status == OK).then_some(()).ok_or(status)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Runtime_free(handle: *mut RtRuntime) -> RtResult {
    if handle.is_null() {
        return OK;
    }
    boundary(|| {
        // SAFETY: The host provides unique ownership and stops all concurrent calls.
        let mut host = unsafe { Box::from_raw(handle) };
        let session = host.session.get_mut().map_err(|_| INTERNAL_ERROR)?;
        session.runtime.request_shutdown();
        let status = session.await_terminal(&host.executor, None);
        (status == OK).then_some(()).ok_or(status)
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Runtime_join(handle: *const RtRuntime, network: u64) -> RtResult {
    // SAFETY: The caller keeps the handle live.
    unsafe {
        with_runtime(handle, |host| {
            host.executor
                .block_on(host.node.join(network))
                .map_err(runtime_status)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Runtime_leave(handle: *const RtRuntime, network: u64) -> RtResult {
    // SAFETY: The caller keeps the handle live.
    unsafe {
        with_runtime(handle, |host| {
            host.executor
                .block_on(host.node.leave(network))
                .map_err(runtime_status)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Runtime_setNetworkEnabled(
    handle: *const RtRuntime,
    network: u64,
    enabled: u8,
) -> RtResult {
    if enabled > 1 {
        return INVALID_ARGUMENT;
    }
    // SAFETY: The caller keeps the handle live.
    unsafe {
        with_runtime(handle, |host| {
            let _session = host.session.try_lock().map_err(lock_status)?;
            host.executor.block_on(async {
                if !host
                    .node
                    .network_memberships()
                    .await
                    .map_err(runtime_status)?
                    .iter()
                    .any(|member| member.id == network)
                {
                    return Err(NOT_FOUND);
                }
                host.node
                    .set_network_enabled(network, enabled != 0)
                    .await
                    .map_err(runtime_status)
            })
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Runtime_requestNetworkConfiguration(
    handle: *const RtRuntime,
    network: u64,
) -> RtResult {
    // SAFETY: The caller keeps the handle live.
    unsafe {
        with_runtime(handle, |host| {
            host.executor
                .block_on(host.node.request_network_configuration(network))
                .map_err(runtime_status)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Runtime_status(
    handle: *const RtRuntime,
    output: *mut *mut RtStatusSnapshot,
) -> RtResult {
    // SAFETY: The caller supplies a live handle and writable output slot.
    unsafe {
        query(output, || {
            let host = handle.as_ref().ok_or(INVALID_ARGUMENT)?;
            host.executor
                .block_on(host.node.status())
                .map(RtStatusSnapshot::new)
                .map_err(runtime_status)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Runtime_peers(
    handle: *const RtRuntime,
    output: *mut *mut RtPeerList,
) -> RtResult {
    // SAFETY: The caller supplies a live handle and writable output slot.
    unsafe {
        query(output, || {
            let host = handle.as_ref().ok_or(INVALID_ARGUMENT)?;
            let peers = host
                .executor
                .block_on(host.node.peers())
                .map_err(runtime_status)?;
            Ok(RtPeerList(
                peers.into_iter().map(PeerSnapshot::new).collect(),
            ))
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Runtime_peerNetworkIps(
    handle: *const RtRuntime,
    peers: *const u64,
    count: usize,
    output: *mut *mut RtPeerNetworkIpList,
) -> RtResult {
    // SAFETY: The handle and peer array are live and the output is writable.
    unsafe {
        query(output, || {
            let host = handle.as_ref().ok_or(INVALID_ARGUMENT)?;
            let peers = crate::read_peer_ids(peers, count)?.to_vec();
            host.executor
                .block_on(host.node.peer_network_ips(peers))
                .map(RtPeerNetworkIpList::from)
                .map_err(runtime_status)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Runtime_requestPeerNetworkCredentials(
    handle: *const RtRuntime,
    peer: u64,
    network: u64,
) -> RtResult {
    if peer == 0 || peer >> 40 != 0 || network == 0 {
        return INVALID_ARGUMENT;
    }
    // SAFETY: The caller keeps the runtime handle live.
    unsafe {
        with_runtime(handle, |host| {
            host.executor
                .block_on(host.node.request_peer_network_credentials(peer, network))
                .map_err(runtime_status)?
                .then_some(())
                .ok_or(NOT_FOUND)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Runtime_network(
    handle: *const RtRuntime,
    network: u64,
    output: *mut *mut RtNetworkSnapshot,
) -> RtResult {
    // SAFETY: The caller supplies a live handle and writable output slot.
    unsafe {
        query(output, || {
            let host = handle.as_ref().ok_or(INVALID_ARGUMENT)?;
            host.executor
                .block_on(host.node.network(network))
                .map_err(runtime_status)?
                .map(RtNetworkSnapshot::new)
                .ok_or(NOT_FOUND)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Runtime_diagnostics(
    handle: *const RtRuntime,
    output: *mut *mut RtBuffer,
) -> RtResult {
    // SAFETY: The caller supplies a live handle and writable output slot.
    unsafe {
        query(output, || {
            let host = handle.as_ref().ok_or(INVALID_ARGUMENT)?;
            host.executor.block_on(async {
            let status = host.node.status().await.map_err(runtime_status)?;
            let members = host.node.network_memberships().await.map_err(runtime_status)?;
            let networks = host.node.networks().await.map_err(runtime_status)?;
            let peers = host.node.peers().await.map_err(runtime_status)?;
            let moons = host.node.managed_moons().await.map_err(runtime_status)?;
            let networks: Vec<_> = networks.iter().map(|network| {
                json!({"id": format!("{:016x}", network.id), "revision": network.revision,
                    "status": format!("{:?}", network.status), "mtu": network.mtu})
            }).collect();
            let peers: Vec<_> = peers.iter().map(|peer| json!({
                "id": peer.id.to_string(), "role": format!("{:?}", peer.role), "latencyMs": peer.latency_ms
            })).collect();
            let members: Vec<_> = members.iter().map(|member| json!({
                "id": format!("{:016x}", member.id), "enabled": member.enabled, "name": member.name
            })).collect();
            buffer(json!({
                "schema": 1, "nodeId": status.id.to_string(), "online": status.online,
                "networks": networks, "memberships": members, "peers": peers, "moons": moon::view(moons)
            }))
        })
        })
    }
}

fn buffer(value: serde_json::Value) -> Result<RtBuffer, RtResult> {
    serde_json::to_vec(&value)
        .map(RtBuffer)
        .map_err(|_| INTERNAL_ERROR)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Buffer_bytes(buffer: *const RtBuffer) -> RtBytes {
    // SAFETY: A non-null buffer remains live until the caller frees it.
    unsafe { buffer.as_ref() }.map_or(RtBytes::view(&[]), |buffer| RtBytes::view(&buffer.0))
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Buffer_free(buffer: *mut RtBuffer) {
    if !buffer.is_null() {
        // SAFETY: The caller relinquishes this allocated buffer exactly once.
        drop(unsafe { Box::from_raw(buffer) });
    }
}
