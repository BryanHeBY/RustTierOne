//! Expose Moon management and authenticated probes over host-selected paths.

use std::{net::TcpStream, time::Duration};

use rusttier::{ManagedMoon, MoonDiagnosticError, MoonEndpoint, ResolvedMoonEndpoint};
use serde_json::{Value, json};
use socket2::{Protocol, Type};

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
        session: &Session,
        candidate: ResolvedMoonEndpoint,
    ) -> Result<ResolvedMoonEndpoint, RtResult> {
        let Some(socket) = candidate.stream_socket() else {
            return Ok(candidate);
        };
        let attached = session
            .moon_streams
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
            let mut session = host
                .moon_session(generation)
                .inspect_err(|_| host.streams.close(socket))?;
            session
                .moon_streams
                .retain(|&socket, _| host.streams.is_connected(socket));
            session.moon_streams.insert(socket, endpoint);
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
            let mut session = host.session.try_lock().map_err(lock_status)?;
            if session.moon_streams.remove(&socket).is_some() {
                host.streams.close(socket);
                if !session.stopping {
                    host.executor
                        .block_on(host.node.retire_moon_streams(vec![socket]))
                        .map_err(runtime_status)?;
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
            for path in &mut paths {
                *path = host.checked_moon_path(&session, *path)?;
            }
            host.executor
                .block_on(host.node.replace_moon_endpoints(paths))
                .map_err(runtime_status)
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
            let path = host.checked_moon_path(&session, path)?;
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
