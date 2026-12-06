//! Expose bounded peer bandwidth tests as owned, cancellable C handles.

use std::{future::Future, net::TcpStream, time::Duration};

use rusttier::{
    MoonEndpoint, MoonSpeedTestTarget, PeerSpeedTestDirection, PeerSpeedTestError,
    PeerSpeedTestOptions, PeerSpeedTestResult, PeerSpeedTestSupport,
};
use socket2::{Protocol, Type};
use tokio::sync::watch;

use crate::{
    boundary, moon_paths,
    types::{BUSY, HALTED, INVALID_ARGUMENT, NOT_FOUND, RtEndpoint, RtResult},
};

use super::{
    NOT_AUTHORIZED, RtRuntime, STALE_GENERATION, TIMED_OUT, WOULD_BLOCK, io_status, lock_status,
    query, runtime_status, underlay, with_runtime,
};

const CANCELLED: RtResult = -17;
const SUPPORT_PEER_PATH: u32 = 1;
const SUPPORT_MOON_ENDPOINT: u32 = 2;

pub struct RtPeerSpeedTest {
    cancel: watch::Sender<bool>,
    status: watch::Receiver<Option<Result<RtPeerSpeedTestResult, RtResult>>>,
}

#[repr(C)]
pub struct RtPeerSpeedTestOptions {
    duration_ms: u32,
    max_bytes_per_second: u32,
    max_bytes_per_direction: u32,
}

#[repr(C)]
pub struct RtMoonSpeedTestTarget {
    generation: u64,
    world: u64,
    root: u64,
    network: u64,
    remote: RtEndpoint,
    tcp_fd: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct RtPeerSpeedTestDirection {
    bytes_sent: u64,
    bytes_received: u64,
    duration_us: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct RtPeerSpeedTestResult {
    peer: u64,
    network: u64,
    rtt_us: u64,
    upload: RtPeerSpeedTestDirection,
    download: RtPeerSpeedTestDirection,
}

fn micros(duration: Duration) -> u64 {
    u64::try_from(duration.as_micros()).unwrap_or(u64::MAX)
}

impl From<PeerSpeedTestDirection> for RtPeerSpeedTestDirection {
    fn from(direction: PeerSpeedTestDirection) -> Self {
        Self {
            bytes_sent: direction.bytes_sent,
            bytes_received: direction.bytes_received,
            duration_us: micros(direction.duration),
        }
    }
}

impl From<PeerSpeedTestResult> for RtPeerSpeedTestResult {
    fn from(result: PeerSpeedTestResult) -> Self {
        Self {
            peer: result.peer_id,
            network: result.network_id,
            rtt_us: micros(result.rtt),
            upload: result.upload.into(),
            download: result.download.into(),
        }
    }
}

fn test_status(error: PeerSpeedTestError) -> RtResult {
    match error {
        PeerSpeedTestError::InvalidOptions => INVALID_ARGUMENT,
        PeerSpeedTestError::Unauthorized => NOT_AUTHORIZED,
        PeerSpeedTestError::Busy => BUSY,
        PeerSpeedTestError::Unavailable => NOT_FOUND,
        PeerSpeedTestError::Timeout => TIMED_OUT,
        PeerSpeedTestError::Cancelled => CANCELLED,
        PeerSpeedTestError::Runtime(error) => runtime_status(error),
    }
}

fn limits(input: Option<&RtPeerSpeedTestOptions>) -> Result<PeerSpeedTestOptions, RtResult> {
    input
        .map_or_else(PeerSpeedTestOptions::default, |input| {
            PeerSpeedTestOptions {
                duration_ms: input.duration_ms,
                max_bytes_per_second: input.max_bytes_per_second,
                max_bytes_per_direction: input.max_bytes_per_direction,
            }
        })
        .validate()
        .map_err(test_status)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Runtime_peerSpeedTestSupport(
    handle: *const RtRuntime,
    peer: u64,
    network: u64,
    output: *mut u32,
) -> RtResult {
    if output.is_null() {
        return INVALID_ARGUMENT;
    }
    // SAFETY: The caller keeps the runtime live and supplies a writable output.
    unsafe {
        output.write(0);
        with_runtime(handle, |host| {
            let support = host
                .executor
                .block_on(host.node.peer_speed_test_support(peer, network))
                .map_err(test_status)?;
            if let PeerSpeedTestSupport::Confirmed { moon_endpoint } = support {
                let paths = SUPPORT_PEER_PATH
                    | if moon_endpoint {
                        SUPPORT_MOON_ENDPOINT
                    } else {
                        0
                    };
                output.write(paths);
            }
            Ok(())
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Runtime_selectPeerSpeedTestNetwork(
    handle: *const RtRuntime,
    peer: u64,
    output: *mut u64,
) -> RtResult {
    if output.is_null() {
        return INVALID_ARGUMENT;
    }
    // SAFETY: The caller keeps the runtime live and supplies a writable output.
    unsafe {
        output.write(0);
        with_runtime(handle, |host| {
            if peer == 0 || peer >> 40 != 0 {
                return Err(INVALID_ARGUMENT);
            }
            let network = host
                .executor
                .block_on(host.node.select_peer_speed_test_network(peer))
                .map_err(runtime_status)?
                .ok_or(NOT_FOUND)?;
            output.write(network);
            Ok(())
        })
    }
}

impl RtPeerSpeedTest {
    fn start(
        host: &RtRuntime,
        operation: impl Future<Output = Result<PeerSpeedTestResult, RtResult>> + Send + 'static,
    ) -> Self {
        let (cancel, mut cancel_request) = watch::channel(false);
        let (report, status) = watch::channel(None);
        host.executor.spawn(async move {
            let result = tokio::select! {
                biased;
                _ = cancel_request.changed() => Err(CANCELLED),
                result = operation => result.map(Into::into),
            };
            report.send_replace(Some(result));
        });
        Self { cancel, status }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Runtime_startPeerSpeedTest(
    handle: *const RtRuntime,
    peer: u64,
    network: u64,
    options: *const RtPeerSpeedTestOptions,
    output: *mut *mut RtPeerSpeedTest,
) -> RtResult {
    // SAFETY: The caller keeps the runtime and options live and supplies writable output.
    unsafe {
        query(output, || {
            let host = handle.as_ref().ok_or(INVALID_ARGUMENT)?;
            if peer == 0 || peer >> 40 != 0 || network == 0 {
                return Err(INVALID_ARGUMENT);
            }
            let session = host.session.try_lock().map_err(lock_status)?;
            if session.stopping || host.node.memberships().has_changed().is_err() {
                return Err(HALTED);
            }
            let options = limits(options.as_ref())?;
            let node = host.node.clone();
            Ok(RtPeerSpeedTest::start(host, async move {
                node.peer_speed_test(peer, network, options)
                    .await
                    .map_err(test_status)
            }))
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Runtime_startMoonSpeedTest(
    handle: *const RtRuntime,
    target: *const RtMoonSpeedTestTarget,
    options: *const RtPeerSpeedTestOptions,
    output: *mut *mut RtPeerSpeedTest,
) -> RtResult {
    // SAFETY: The caller keeps the runtime, inputs and any TCP descriptor live.
    unsafe {
        query(output, || {
            let host = handle.as_ref().ok_or(INVALID_ARGUMENT)?;
            let target = target.as_ref().ok_or(INVALID_ARGUMENT)?;
            let _session = host.moon_session(target.generation)?;
            let mut generation = host.binding.subscribe();
            let socket = target.generation as i64;
            let options = limits(options.as_ref())?;
            moon_paths::validate_ids(target.world, target.root)?;
            let address = target.remote.socket()?;
            if target.network == 0 || target.tcp_fd < -1 || !MoonEndpoint::accepts_address(address)
            {
                return Err(INVALID_ARGUMENT);
            }
            let tcp = if target.tcp_fd >= 0 {
                let fd = underlay::duplicate(target.tcp_fd, Type::STREAM, Protocol::TCP)
                    .map_err(io_status)?;
                let stream = TcpStream::from(fd);
                stream.set_nonblocking(true).map_err(io_status)?;
                Some(stream)
            } else {
                None
            };
            let target = MoonSpeedTestTarget {
                world: target.world,
                root: target.root,
                address,
                network_id: target.network,
            };
            let node = host.node.clone();
            let streams = host.streams.clone();
            Ok(RtPeerSpeedTest::start(host, async move {
                let measure = async {
                    let result = if let Some(tcp) = tcp {
                        let tcp = tokio::net::TcpStream::from_std(tcp).map_err(io_status)?;
                        streams
                            .speed_test_moon_path(&node, target, Some(tcp), options)
                            .await
                    } else {
                        let endpoint = rusttier::ResolvedMoonEndpoint::udp_on_socket(
                            target.world,
                            target.root,
                            target.address,
                            socket,
                        )
                        .ok_or(INVALID_ARGUMENT)?;
                        node.moon_speed_test(endpoint, target.network_id, options)
                            .await
                    };
                    result.map(|result| result.measurement).map_err(test_status)
                };
                tokio::select! {
                    biased;
                    _ = generation.changed() => Err(STALE_GENERATION),
                    result = measure => result,
                }
            }))
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_PeerSpeedTest_poll(
    test: *const RtPeerSpeedTest,
    output: *mut RtPeerSpeedTestResult,
) -> RtResult {
    if output.is_null() {
        return INVALID_ARGUMENT;
    }
    boundary(|| {
        // SAFETY: The caller supplies a live test and writable output.
        unsafe {
            output.write(RtPeerSpeedTestResult::default());
            let status = &test.as_ref().ok_or(INVALID_ARGUMENT)?.status;
            let closed = status.has_changed().is_err();
            if let Some(result) = *status.borrow() {
                output.write(result?);
                return Ok(());
            }
            // If the Runtime was dropped, the test task can end before reporting.
            if closed {
                return Err(HALTED);
            }
        }
        Err(WOULD_BLOCK)
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_PeerSpeedTest_cancel(test: *const RtPeerSpeedTest) -> RtResult {
    boundary(|| {
        // SAFETY: The caller keeps the test live.
        let test = unsafe { test.as_ref() }.ok_or(INVALID_ARGUMENT)?;
        test.cancel.send_replace(true);
        Ok(())
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_PeerSpeedTest_free(test: *mut RtPeerSpeedTest) {
    if !test.is_null() {
        // SAFETY: The caller provides unique ownership with no concurrent calls.
        drop(unsafe { Box::from_raw(test) });
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Runtime_setPeerSpeedTestResponder(
    handle: *const RtRuntime,
    enabled: u8,
) -> RtResult {
    // SAFETY: The caller keeps the runtime live.
    unsafe {
        with_runtime(handle, |host| {
            if enabled > 1 {
                return Err(INVALID_ARGUMENT);
            }
            host.executor
                .block_on(host.node.set_peer_speed_test_responder(enabled == 1))
                .map_err(runtime_status)
        })
    }
}
