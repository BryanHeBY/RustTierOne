//! Expose Moon management and authenticated probes over host-selected paths.

use std::{net::TcpStream, time::Duration};

use rusttier::{ManagedMoon, MoonEndpoint, MoonTcpStreams, ResolvedMoonEndpoint};
use serde_json::{Value, json};
use socket2::{Protocol, Type};

use crate::{
    boundary,
    types::{INVALID_ARGUMENT, NOT_FOUND, RtBytes, RtEndpoint, RtResult, error_code},
};

use super::{
    RtBuffer, RtRuntime, STALE_GENERATION, buffer, io_status, query, runtime_status, underlay,
    with_runtime,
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

#[repr(C)]
#[derive(Default)]
pub struct RtMoonProbe {
    outcome: u32,
    elapsed_ms: u64,
}

struct Stream<'a>(&'a MoonTcpStreams, i64);

impl Drop for Stream<'_> {
    fn drop(&mut self) {
        self.0.close(self.1);
    }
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
    if output.is_null() {
        return INVALID_ARGUMENT;
    }
    // SAFETY: The caller provides writable output, a live node and an optional live TCP FD.
    unsafe {
        output.write(RtMoonProbe::default());
        with_runtime(handle, |host| {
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
            let mut network = host.binding.subscribe();
            let result = host.executor.block_on(async {
                let diagnostic = async {
                    let _stream;
                    let target = if let Some(socket) = tcp {
                        let socket = tokio::net::TcpStream::from_std(socket).map_err(io_status)?;
                        let target = match host.streams.connect(socket, world, root).await {
                            Ok(target) => target,
                            Err(_) => return Ok(RtMoonProbe { outcome: 3, elapsed_ms: 0 }),
                        };
                        _stream = target.stream_socket().map(|id| Stream(&host.streams, id));
                        target
                    } else {
                        ResolvedMoonEndpoint::udp(world, root, address)
                    };
                    let ticket = host.node.start_moon_diagnostic(target).await.map_err(runtime_status)?
                        .ok_or(NOT_FOUND)?;
                    let elapsed_ms = host.node.wait_for_moon_diagnostic(ticket).await.map_err(runtime_status)?;
                    Ok::<_, RtResult>(RtMoonProbe { outcome: 1, elapsed_ms })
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
