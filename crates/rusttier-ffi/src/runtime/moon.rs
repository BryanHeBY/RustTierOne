//! Expose Moon management and authenticated probes over host-selected paths.

use std::{collections::BTreeMap, net::TcpStream, sync::Arc, time::Duration};

use rusttier::{
    ManagedMoon, MoonDiagnosticError, MoonEndpoint, MoonTcpStreams, NodeHandle,
    ResolvedMoonEndpoint,
};
use serde_json::{Value, json};
use socket2::{Protocol, Type};
use tokio::sync::{Mutex, broadcast};

use crate::{
    boundary,
    moon_paths::{self, RtMoonEndpointCandidate},
    types::{HALTED, INVALID_ARGUMENT, NOT_FOUND, RtBytes, RtEndpoint, RtResult, error_code},
};

use super::{
    RtBuffer, RtRuntime, STALE_GENERATION, Session, buffer, io_status, lock_status, query,
    runtime_status, underlay, with_runtime,
};

pub(super) fn view(moons: Vec<ManagedMoon>) -> Vec<Value> {
    moons.into_iter().map(|moon| {
        let roots: Vec<_> = moon.definition.iter().flat_map(|definition| {
            definition.roots.iter().map(move |root| {
                let root_id = root.node_address();
                let endpoints = root.stable_endpoints.iter().copied().map(MoonEndpoint::udp)
                    .chain(root_id.and_then(|id| definition.extended_endpoints.get(&id))
                        .into_iter().flatten().cloned())
                    .map(|endpoint| endpoint.to_string())
                    .collect::<std::collections::BTreeSet<_>>();
                json!({"id": root_id.map(|id| format!("{id:010x}")), "endpoints": endpoints})
            })
        }).collect();
        json!({
            "id": format!("{:016x}", moon.id), "name": moon.name,
            "seed": moon.seed.map(|id| format!("{id:010x}")),
            "revision": moon.definition.as_ref().map(|definition| definition.timestamp),
            "waiting": moon.definition.is_none(), "directRootPath": moon.direct_root_path, "roots": roots
        })
    }).collect()
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_inspectMoon(encoded: RtBytes, world: *mut u64) -> RtResult {
    if world.is_null() {
        return INVALID_ARGUMENT;
    }
    boundary(|| {
        // SAFETY: The caller keeps the input readable and output writable.
        unsafe {
            world.write(0);
            world.write(rusttier::moon_id(encoded.packet()?).map_err(error_code)?);
        }
        Ok(())
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Runtime_configureMoon(
    handle: *const RtRuntime,
    world: u64,
    seed: u64,
    name: RtBytes,
    encoded: RtBytes,
) -> RtResult {
    // SAFETY: The node and both input spans are valid until the call returns.
    unsafe {
        with_runtime(handle, |host| {
            let name = if name.data.is_null() && name.size == 0 {
                None
            } else {
                Some(
                    std::str::from_utf8(name.packet()?)
                        .map_err(|_| INVALID_ARGUMENT)?
                        .to_owned(),
                )
            };
            let encoded = encoded.packet()?;
            if world == 0
                || encoded.len() > rusttier::WORLD_MAX_SIZE
                || (seed != 0 && !encoded.is_empty())
            {
                return Err(INVALID_ARGUMENT);
            }
            let definition = (!encoded.is_empty()).then(|| encoded.to_vec());
            host.executor
                .block_on(host.node.configure_moon(
                    world,
                    (seed != 0).then_some(seed),
                    name,
                    definition,
                ))
                .map_err(runtime_status)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Runtime_moons(
    handle: *const RtRuntime,
    output: *mut *mut RtBuffer,
) -> RtResult {
    // SAFETY: The caller supplies a live node and writable output slot.
    unsafe {
        query(output, || {
            let host = handle.as_ref().ok_or(INVALID_ARGUMENT)?;
            let moons = host
                .executor
                .block_on(host.node.managed_moons())
                .map_err(runtime_status)?;
            buffer(json!({"schema": 1, "moons": view(moons)}))
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Runtime_deorbit(handle: *const RtRuntime, world: u64) -> RtResult {
    // SAFETY: The caller keeps the node live.
    unsafe {
        with_runtime(handle, |host| {
            host.executor
                .block_on(host.node.deorbit(world))
                .map_err(runtime_status)
        })
    }
}

/// Keep the last accepted candidates so EOF can withdraw only the expired
/// stream. Native socket retirement alone leaves the preferred candidates intact.
#[derive(Default)]
pub(super) struct RegisteredPaths {
    attached: BTreeMap<i64, ResolvedMoonEndpoint>,
    installed: Vec<ResolvedMoonEndpoint>,
}

impl RegisteredPaths {
    pub(super) fn clear(&mut self) -> Vec<i64> {
        self.installed.clear();
        std::mem::take(&mut self.attached).into_keys().collect()
    }

    async fn retire(&mut self, node: &NodeHandle, sockets: Vec<i64>) -> Result<(), RtResult> {
        if sockets.is_empty() {
            return Ok(());
        }
        let mut retained = self.installed.clone();
        retained.retain(|path| !path.stream_socket().is_some_and(|id| sockets.contains(&id)));
        if retained.len() != self.installed.len() {
            node.replace_moon_endpoints(retained.clone())
                .await
                .map_err(runtime_status)?;
            self.installed = retained;
        }
        node.retire_moon_streams(sockets.clone())
            .await
            .map_err(runtime_status)?;
        for id in sockets {
            self.attached.remove(&id);
        }
        Ok(())
    }
}

/// Serialize EOF with candidate installation, including the final native
/// update. The executor worker must never block on the C session mutex.
pub(super) async fn reap_streams(
    node: NodeHandle,
    streams: MoonTcpStreams,
    mut closed: broadcast::Receiver<i64>,
    paths: Arc<Mutex<RegisteredPaths>>,
) {
    loop {
        let event = tokio::select! {
            _ = node.wait_for_stop() => return,
            event = closed.recv() => event,
        };
        let mut paths = paths.lock().await;
        let retired = match event {
            Ok(id) if paths.attached.contains_key(&id) => vec![id],
            Ok(_) => continue, // A temporary probe, or a stream already retired by the host.
            Err(broadcast::error::RecvError::Closed) => return,
            Err(broadcast::error::RecvError::Lagged(_)) => paths
                .attached
                .keys()
                .copied()
                .filter(|id| !streams.is_connected(*id))
                .collect(),
        };
        if paths.retire(&node, retired).await == Err(HALTED) {
            return;
        }
    }
}

impl RtRuntime {
    pub(super) fn moon_session(
        &self,
        generation: u64,
    ) -> Result<std::sync::MutexGuard<'_, Session>, RtResult> {
        let session = self.session.try_lock().map_err(lock_status)?;
        if session.stopping || self.node.memberships().has_changed().is_err() {
            return Err(HALTED);
        }
        if generation == 0 || self.binding.borrow().generation as u64 != generation {
            return Err(STALE_GENERATION);
        }
        Ok(session)
    }

    fn checked_moon_path(
        &self,
        paths: &RegisteredPaths,
        candidate: ResolvedMoonEndpoint,
    ) -> Result<ResolvedMoonEndpoint, RtResult> {
        let Some(socket) = candidate.stream_socket() else {
            return Ok(candidate);
        };
        let attached = paths
            .attached
            .get(&socket)
            .copied()
            .filter(|_| self.streams.is_connected(socket))
            .ok_or(NOT_FOUND)?;
        candidate.normalize_stream(attached).ok_or(NOT_FOUND)
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Runtime_attachMoonStream(
    handle: *const RtRuntime,
    generation: u64,
    world: u64,
    root: u64,
    tcp_fd: i32,
    output: *mut i64,
) -> RtResult {
    if output.is_null() {
        return INVALID_ARGUMENT;
    }
    // SAFETY: The caller supplies a live node, TCP descriptor and writable output.
    unsafe {
        output.write(-1);
        with_runtime(handle, |host| {
            moon_paths::validate_ids(world, root)?;
            let mut network = {
                let _session = host.moon_session(generation)?;
                let network = host.binding.subscribe();
                if network
                    .borrow()
                    .local_address()
                    .map_err(io_status)?
                    .is_none()
                {
                    return Err(STALE_GENERATION);
                }
                network
            };
            let tcp = TcpStream::from(
                underlay::duplicate(tcp_fd, Type::STREAM, Protocol::TCP).map_err(io_status)?,
            );
            let address = tcp.peer_addr().map_err(io_status)?;
            if !MoonEndpoint::accepts_address(address) {
                return Err(INVALID_ARGUMENT);
            }
            tcp.set_nonblocking(true).map_err(io_status)?;
            let endpoint = host.executor.block_on(async {
                let tcp = tokio::net::TcpStream::from_std(tcp).map_err(io_status)?;
                tokio::select! {
                    biased;
                    _ = network.changed() => Err(STALE_GENERATION),
                    result = host.streams.connect(tcp, world, root) => result.map_err(io_status),
                }
            })?;
            let socket = endpoint
                .stream_socket()
                .expect("attached Moon connection has a stream socket ID");
            let session = host
                .moon_session(generation)
                .inspect_err(|_| host.streams.close(socket))?;
            let mut paths = session.moon_paths.blocking_lock();
            // If the reaper saw EOF before publication it had nothing to remove.
            if !host.streams.is_connected(socket) {
                return Err(NOT_FOUND);
            }
            paths.attached.insert(socket, endpoint);
            output.write(socket);
            Ok(())
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Runtime_closeMoonStream(handle: *const RtRuntime, socket: i64) -> RtResult {
    // SAFETY: The caller keeps the handle live.
    unsafe {
        with_runtime(handle, |host| {
            let session = host.session.try_lock().map_err(lock_status)?;
            let mut paths = session.moon_paths.blocking_lock();
            if paths.attached.contains_key(&socket) {
                host.streams.close(socket);
                if session.stopping {
                    paths.attached.remove(&socket);
                } else {
                    host.executor
                        .block_on(paths.retire(&host.node, vec![socket]))?;
                }
            }
            Ok(())
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Runtime_replaceMoonEndpoints(
    handle: *const RtRuntime,
    generation: u64,
    endpoints: *const RtMoonEndpointCandidate,
    count: usize,
) -> RtResult {
    // SAFETY: The caller supplies a live node and readable input span.
    unsafe {
        with_runtime(handle, |host| {
            let session = host.moon_session(generation)?;
            let mut paths = moon_paths::read(endpoints, count)?;
            let mut registry = session.moon_paths.blocking_lock();
            for path in &mut paths {
                *path = host.checked_moon_path(&registry, *path)?;
            }
            host.executor
                .block_on(host.node.replace_moon_endpoints(paths.clone()))
                .map_err(runtime_status)?;
            registry.installed = paths;
            Ok(())
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Runtime_refreshMoonEndpoint(
    handle: *const RtRuntime,
    generation: u64,
    endpoint: *const RtMoonEndpointCandidate,
) -> RtResult {
    // SAFETY: The caller supplies a live node and readable endpoint.
    unsafe {
        with_runtime(handle, |host| {
            let session = host.moon_session(generation)?;
            let path = endpoint.as_ref().ok_or(INVALID_ARGUMENT)?.path()?;
            let registry = session.moon_paths.blocking_lock();
            let path = host.checked_moon_path(&registry, path)?;
            host.executor
                .block_on(host.node.probe_moon_endpoint(path))
                .map_err(runtime_status)
        })
    }
}

#[repr(C)]
#[derive(Default)]
pub struct RtMoonProbe {
    outcome: u32,
    elapsed_ms: u64,
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Runtime_probeMoonEndpoint(
    handle: *const RtRuntime,
    world: u64,
    root: u64,
    remote: *const RtEndpoint,
    tcp_fd: i32,
    timeout_ms: u32,
    output: *mut RtMoonProbe,
) -> RtResult {
    // SAFETY: The caller provides writable output, a live node and an optional live TCP FD.
    unsafe {
        probe(
            handle,
            None,
            (world, root, remote, tcp_fd),
            timeout_ms,
            output,
        )
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Runtime_probeMoonEndpointAtGeneration(
    handle: *const RtRuntime,
    generation: u64,
    world: u64,
    root: u64,
    remote: *const RtEndpoint,
    tcp_fd: i32,
    timeout_ms: u32,
    output: *mut RtMoonProbe,
) -> RtResult {
    // SAFETY: The caller provides writable output, a live node and an optional live TCP FD.
    unsafe {
        probe(
            handle,
            Some(generation),
            (world, root, remote, tcp_fd),
            timeout_ms,
            output,
        )
    }
}

/// The caller keeps the runtime, descriptor and endpoint live and supplies writable output.
unsafe fn probe(
    handle: *const RtRuntime,
    generation: Option<u64>,
    (world, root, remote, tcp_fd): (u64, u64, *const RtEndpoint, i32),
    timeout_ms: u32,
    output: *mut RtMoonProbe,
) -> RtResult {
    if output.is_null() {
        return INVALID_ARGUMENT;
    }
    // SAFETY: The caller provides writable output, a live node and an optional live TCP FD.
    unsafe {
        output.write(RtMoonProbe::default());
        with_runtime(handle, |host| {
            let mut network = if let Some(generation) = generation {
                let _session = host.moon_session(generation)?;
                host.binding.subscribe()
            } else {
                host.binding.subscribe()
            };
            let socket = generation.map_or_else(|| network.borrow().generation, |id| id as i64);
            if tcp_fd < -1 || timeout_ms == 0 || timeout_ms > 24_000 {
                return Err(INVALID_ARGUMENT);
            }
            let address = remote.as_ref().ok_or(INVALID_ARGUMENT)?.socket()?;
            if address.port() == 0 || address.ip().is_unspecified() {
                return Err(INVALID_ARGUMENT);
            }
            let tcp = if tcp_fd >= 0 {
                let socket = TcpStream::from(
                    underlay::duplicate(tcp_fd, Type::STREAM, Protocol::TCP).map_err(io_status)?,
                );
                let peer = socket.peer_addr().map_err(io_status)?;
                if peer.port() != address.port()
                    || peer.ip().to_canonical() != address.ip().to_canonical()
                {
                    return Err(INVALID_ARGUMENT);
                }
                socket.set_nonblocking(true).map_err(io_status)?;
                Some(socket)
            } else {
                None
            };
            let connected = tcp.is_some();
            let result = host.executor.block_on(async {
                let diagnostic = async {
                    let result = if let Some(tcp) = tcp {
                        let tcp = tokio::net::TcpStream::from_std(tcp).map_err(io_status)?;
                        host.streams.probe_moon_path(&host.node, world, root, address, Some(tcp)).await
                    } else {
                        let path = ResolvedMoonEndpoint::udp_on_socket(world, root, address, socket)
                            .ok_or(INVALID_ARGUMENT)?;
                        host.node.probe_moon_path(path).await
                    };
                    match result {
                        Ok(elapsed_ms) => Ok(RtMoonProbe { outcome: 1, elapsed_ms }),
                        Err(MoonDiagnosticError::Transport(_)) => Ok(RtMoonProbe { outcome: 3, elapsed_ms: 0 }),
                        Err(MoonDiagnosticError::Unavailable) => Err(NOT_FOUND),
                        Err(MoonDiagnosticError::Runtime(error)) => Err(runtime_status(error)),
                    }
                };
                tokio::select! {
                    biased;
                    _ = network.changed() => Err(STALE_GENERATION),
                    result = tokio::time::timeout(Duration::from_millis(timeout_ms.into()), diagnostic) => {
                        result.unwrap_or(Ok(RtMoonProbe { outcome: if connected { 3 } else { 2 }, elapsed_ms: 0 }))
                    }
                }
            })?;
            output.write(result);
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusttier::{MoonTcpTransport, NodeOptions, NodeRuntime, StateKey, StateStore};
    use std::io;
    use tokio::sync::watch;

    struct NoStore;
    impl StateStore for NoStore {
        fn load(&mut self, _: StateKey) -> io::Result<Option<Vec<u8>>> {
            Ok(None)
        }

        fn save(&mut self, _: StateKey, _: Option<&[u8]>) -> io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn eof_and_lag_reap_only_detached_streams_and_keep_udp_candidates() {
        let (_tx, rx) = watch::channel(Arc::new(underlay::Binding::offline(0)));
        let (transport, streams) = MoonTcpTransport::new(underlay::Underlay(rx));
        let runtime = NodeRuntime::start(NoStore, transport, NodeOptions::default())
            .await
            .unwrap();
        let node = runtime.handle();
        let address = "192.168.1.30:9993".parse().unwrap();
        let udp = ResolvedMoonEndpoint::udp(1, 2, address);
        let first = 1 << 62;
        let first_path = ResolvedMoonEndpoint::stream(1, 2, address, first)
            .unwrap()
            .with_preference(true);
        let second_path = ResolvedMoonEndpoint::stream(1, 2, address, first + 1).unwrap();
        let installed = vec![udp, first_path, second_path];
        node.replace_moon_endpoints(installed.clone())
            .await
            .unwrap();
        let paths = Arc::new(Mutex::new(RegisteredPaths {
            attached: BTreeMap::from([(first, first_path), (first + 1, second_path)]),
            installed,
        }));
        // Drive the same bounded broadcast as closed_streams without networking.
        let (events, closed) = broadcast::channel(1);
        let task = tokio::spawn(reap_streams(node, streams, closed, paths.clone()));
        let wait_for = async |count| {
            tokio::time::timeout(Duration::from_secs(2), async {
                while paths.lock().await.attached.len() != count {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap()
        };
        events.send(first).unwrap();
        wait_for(1).await;
        assert_eq!(paths.lock().await.installed, [udp, second_path]);
        // Lose the second socket's event to unrelated diagnostic traffic.
        events.send(first + 1).unwrap();
        events.send(first + 2).unwrap();
        wait_for(0).await;
        assert_eq!(paths.lock().await.installed, [udp]);
        runtime.shutdown().await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
    }
}
