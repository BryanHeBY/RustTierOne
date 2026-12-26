//! Expose authenticated peer bandwidth tests as owned, cancellable C handles.

use std::{future::Future, net::TcpStream, time::Duration};

use rusttier::{
    MoonEndpoint, MoonSpeedTestTarget, PeerMeasurementMode, PeerMeasurementResult,
    PeerSpeedTestDirection, PeerSpeedTestError, PeerSpeedTestOptions, PeerSpeedTestResult,
    PeerSpeedTestSupport,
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
const MEASUREMENT_UNCONFIRMED: RtResult = -18;
const SUPPORT_PEER_PATH: u32 = 1;
const SUPPORT_MOON_ENDPOINT: u32 = 2;

pub struct RtTestHandle<T> {
    cancel: watch::Sender<bool>,
    status: watch::Receiver<Option<Result<T, RtResult>>>,
}

pub type RtPeerSpeedTest = RtTestHandle<RtPeerSpeedTestResult>;
pub type RtPeerMeasurement = RtTestHandle<RtPeerMeasurementResult>;

#[repr(C)]
pub struct RtPeerMeasurementOptions {
    struct_size: u32,
    mode: u32,
    duration_ms: u32,
    max_bytes_per_second: u32,
    max_bytes_per_direction: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct RtPeerMeasurementResult {
    peer: u64,
    network: u64,
    rtt_us: u64,
    jitter_us: u64,
    upload: RtPeerSpeedTestDirection,
    download: RtPeerSpeedTestDirection,
    available: u32,
    reserved: u32,
}

const MEASUREMENT_JITTER: u32 = 1 << 0;
const MEASUREMENT_DOWNLOAD: u32 = 1 << 1;
const MEASUREMENT_UPLOAD: u32 = 1 << 2;

impl From<PeerMeasurementResult> for RtPeerMeasurementResult {
    fn from(result: PeerMeasurementResult) -> Self {
        let mut measured = Self {
            peer: result.peer_id,
            network: result.network_id,
            rtt_us: micros(result.rtt),
            ..Self::default()
        };
        if let Some(jitter) = result.jitter {
            measured.jitter_us = micros(jitter);
            measured.available |= MEASUREMENT_JITTER;
        }
        if let Some(transfer) = result.download {
            measured.download = transfer.into();
            measured.available |= MEASUREMENT_DOWNLOAD;
        }
        if let Some(transfer) = result.upload {
            measured.upload = transfer.into();
            measured.available |= MEASUREMENT_UPLOAD;
        }
        measured
    }
}

impl RtPeerMeasurementOptions {
    /// The first word must be readable for any non-null pointer. A short
    /// version is rejected before obtaining a reference to the full prefix.
    unsafe fn parse(
        input: *const Self,
    ) -> Result<(PeerMeasurementMode, PeerSpeedTestOptions), RtResult> {
        let mut limits = PeerSpeedTestOptions::default();
        if input.is_null() {
            return Ok((
                PeerMeasurementMode::Both,
                PeerSpeedTestOptions::unpaced(limits.duration_ms),
            ));
        }
        // SAFETY: The caller provides an aligned, live input of the declared size.
        let size = unsafe { input.cast::<u32>().read() } as usize;
        if size < std::mem::size_of::<Self>() {
            return Err(INVALID_ARGUMENT);
        }
        let input = unsafe { &*input };
        let mode = match input.mode {
            0 => PeerMeasurementMode::Both,
            1 => PeerMeasurementMode::Ping,
            2 => PeerMeasurementMode::Download,
            3 => PeerMeasurementMode::Upload,
            _ => return Err(INVALID_ARGUMENT),
        };
        if matches!(mode, PeerMeasurementMode::Ping)
            && (input.duration_ms | input.max_bytes_per_second | input.max_bytes_per_direction) != 0
        {
            return Err(INVALID_ARGUMENT);
        }
        if input.duration_ms != 0 {
            limits.duration_ms = input.duration_ms;
        }
        if input.max_bytes_per_second != 0 {
            limits.max_bytes_per_second = input.max_bytes_per_second;
        }
        if input.max_bytes_per_direction != 0 {
            limits.max_bytes_per_direction = input.max_bytes_per_direction;
        }
        if input.max_bytes_per_second == 0 && input.max_bytes_per_direction == 0 {
            limits = PeerSpeedTestOptions::unpaced(limits.duration_ms);
        }
        Ok((mode, limits.validate_measurement().map_err(test_status)?))
    }
}

#[cfg(test)]
mod measurement_options_tests {
    use super::*;

    #[test]
    fn independent_measurement_defaults_are_unpaced_and_explicit_caps_still_work() {
        let legacy = limits(None).unwrap();
        assert_eq!(legacy.duration_ms, 2_000);
        assert_eq!(legacy.max_bytes_per_second, 512 * 1024);
        assert_eq!(legacy.max_bytes_per_direction, 1024 * 1024);
        let (mode, default) = unsafe { RtPeerMeasurementOptions::parse(std::ptr::null()) }.unwrap();
        assert_eq!(mode, PeerMeasurementMode::Both);
        assert_eq!(default, PeerSpeedTestOptions::unpaced(2_000));
        let mut input = RtPeerMeasurementOptions {
            struct_size: std::mem::size_of::<RtPeerMeasurementOptions>() as u32,
            mode: 2,
            duration_ms: 5_000,
            max_bytes_per_second: 0,
            max_bytes_per_direction: 0,
        };
        let (_, custom) = unsafe { RtPeerMeasurementOptions::parse(&input) }.unwrap();
        assert_eq!(custom.duration_ms, 5_000);
        assert_eq!(custom.max_bytes_per_second, 0);
        assert_eq!(custom.max_bytes_per_direction, 0);
        input.max_bytes_per_second = 32 * 1024;
        let (_, explicit) = unsafe { RtPeerMeasurementOptions::parse(&input) }.unwrap();
        assert_eq!(explicit.max_bytes_per_second, input.max_bytes_per_second);
        assert_eq!(
            explicit.max_bytes_per_direction,
            legacy.max_bytes_per_direction
        );
        input.max_bytes_per_direction = 32 * 1024;
        input.max_bytes_per_second = 0;
        let (_, bytes_only) = unsafe { RtPeerMeasurementOptions::parse(&input) }.unwrap();
        assert_eq!(bytes_only.max_bytes_per_second, legacy.max_bytes_per_second);
        assert_eq!(
            bytes_only.max_bytes_per_direction,
            input.max_bytes_per_direction
        );
        input.duration_ms = 10_001;
        assert!(unsafe { RtPeerMeasurementOptions::parse(&input) }.is_err());
    }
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
        PeerSpeedTestError::Unavailable | PeerSpeedTestError::MeasurementUnconfirmed => NOT_FOUND,
        PeerSpeedTestError::Timeout => TIMED_OUT,
        PeerSpeedTestError::Cancelled => CANCELLED,
        PeerSpeedTestError::Runtime(error) => runtime_status(error),
    }
}

fn measurement_status(error: PeerSpeedTestError) -> RtResult {
    match error {
        PeerSpeedTestError::MeasurementUnconfirmed => MEASUREMENT_UNCONFIRMED,
        error => test_status(error),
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

impl<T: Copy + Send + Sync + 'static> RtTestHandle<T> {
    fn start<R: Into<T>>(
        host: &RtRuntime,
        operation: impl Future<Output = Result<R, RtResult>> + Send + 'static,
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

unsafe fn prepare_moon(
    target: &RtMoonSpeedTestTarget,
) -> Result<(MoonSpeedTestTarget, Option<TcpStream>), RtResult> {
    moon_paths::validate_ids(target.world, target.root)?;
    let address = target.remote.socket()?;
    if target.network == 0 || target.tcp_fd < -1 || !MoonEndpoint::accepts_address(address) {
        return Err(INVALID_ARGUMENT);
    }
    let tcp = if target.tcp_fd >= 0 {
        // SAFETY: The caller keeps its borrowed descriptor live until start returns.
        let fd = unsafe { underlay::duplicate(target.tcp_fd, Type::STREAM, Protocol::TCP) }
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
    Ok((target, tcp))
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
            let (target, tcp) = prepare_moon(target)?;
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
    // SAFETY: The caller supplies a live test and writable output.
    unsafe { poll(test, output) }
}

unsafe fn poll<T: Copy + Default>(test: *const RtTestHandle<T>, output: *mut T) -> RtResult {
    if output.is_null() {
        return INVALID_ARGUMENT;
    }
    boundary(|| {
        // SAFETY: The caller supplies a live test and writable output.
        unsafe {
            output.write(T::default());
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
unsafe extern "C" fn RT_Runtime_startPeerMeasurement(
    handle: *const RtRuntime,
    peer: u64,
    network: u64,
    options: *const RtPeerMeasurementOptions,
    output: *mut *mut RtPeerMeasurement,
) -> RtResult {
    // SAFETY: The caller keeps the runtime and options live and supplies writable output.
    unsafe {
        query(output, || {
            let (mode, options) = RtPeerMeasurementOptions::parse(options)?;
            let host = handle.as_ref().ok_or(INVALID_ARGUMENT)?;
            if peer == 0 || peer >> 40 != 0 || network == 0 {
                return Err(INVALID_ARGUMENT);
            }
            let session = host.session.try_lock().map_err(lock_status)?;
            if session.stopping || host.node.memberships().has_changed().is_err() {
                return Err(HALTED);
            }
            let node = host.node.clone();
            Ok(RtPeerMeasurement::start(host, async move {
                node.peer_measurement_with_progress(peer, network, options, mode, None)
                    .await
                    .map_err(measurement_status)
            }))
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Runtime_startMoonMeasurement(
    handle: *const RtRuntime,
    target: *const RtMoonSpeedTestTarget,
    options: *const RtPeerMeasurementOptions,
    output: *mut *mut RtPeerMeasurement,
) -> RtResult {
    // SAFETY: The caller keeps the runtime, inputs and any TCP descriptor live.
    unsafe {
        query(output, || {
            let (mode, options) = RtPeerMeasurementOptions::parse(options)?;
            let host = handle.as_ref().ok_or(INVALID_ARGUMENT)?;
            let target = target.as_ref().ok_or(INVALID_ARGUMENT)?;
            let _session = host.moon_session(target.generation)?;
            let mut generation = host.binding.subscribe();
            let socket = target.generation as i64;
            let (target, tcp) = prepare_moon(target)?;
            let node = host.node.clone();
            let streams = host.streams.clone();
            Ok(RtPeerMeasurement::start(host, async move {
                let measure = async {
                    let result = if let Some(tcp) = tcp {
                        let tcp = tokio::net::TcpStream::from_std(tcp).map_err(io_status)?;
                        streams
                            .measurement_moon_path(&node, target, Some(tcp), options, mode, None)
                            .await
                    } else {
                        let endpoint = rusttier::ResolvedMoonEndpoint::udp_on_socket(
                            target.world,
                            target.root,
                            target.address,
                            socket,
                        )
                        .ok_or(INVALID_ARGUMENT)?;
                        node.moon_measurement_with_progress(
                            endpoint,
                            target.network_id,
                            options,
                            mode,
                            None,
                        )
                        .await
                    };
                    result
                        .map(|result| result.measurement)
                        .map_err(measurement_status)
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
unsafe extern "C" fn RT_PeerMeasurement_poll(
    test: *const RtPeerMeasurement,
    output: *mut RtPeerMeasurementResult,
) -> RtResult {
    // SAFETY: The caller supplies a live test and writable output.
    unsafe { poll(test, output) }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_PeerMeasurement_cancel(test: *const RtPeerMeasurement) -> RtResult {
    boundary(|| {
        // SAFETY: The caller keeps the test live.
        let test = unsafe { test.as_ref() }.ok_or(INVALID_ARGUMENT)?;
        test.cancel.send_replace(true);
        Ok(())
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_PeerMeasurement_free(test: *mut RtPeerMeasurement) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn measurement_poll_only_returns_terminal_results_and_keeps_them_readable() {
        let (sender, status) = watch::channel(None);
        let test = RtPeerMeasurement {
            cancel: watch::channel(false).0,
            status,
        };
        let mut output = RtPeerMeasurementResult {
            available: u32::MAX,
            ..Default::default()
        };
        // SAFETY: The test and output live through each synchronous poll.
        unsafe {
            assert_eq!(RT_PeerMeasurement_poll(&test, &mut output), WOULD_BLOCK);
            assert_eq!(output.available, 0);
            sender.send_replace(Some(Ok(RtPeerMeasurementResult {
                available: MEASUREMENT_DOWNLOAD,
                ..Default::default()
            })));
            drop(sender);
            for _ in 0..2 {
                assert_eq!(
                    RT_PeerMeasurement_poll(&test, &mut output),
                    crate::types::OK
                );
                assert_eq!(output.available, MEASUREMENT_DOWNLOAD);
            }
        }
    }

    #[test]
    fn measurement_availability_distinguishes_omitted_from_zero() {
        let result = RtPeerMeasurementResult::from(PeerMeasurementResult {
            peer_id: 1,
            network_id: 2,
            rtt: Duration::from_millis(3),
            jitter: Some(Duration::ZERO),
            download: Some(PeerSpeedTestDirection {
                bytes_sent: 8,
                bytes_received: 0,
                duration: Duration::from_millis(4),
            }),
            upload: None,
        });
        assert_eq!(result.rtt_us, 3000);
        assert_eq!(result.jitter_us, 0);
        assert_eq!(result.download.bytes_received, 0);
        assert_eq!(result.available, MEASUREMENT_JITTER | MEASUREMENT_DOWNLOAD);
        assert_eq!(
            measurement_status(PeerSpeedTestError::MeasurementUnconfirmed),
            MEASUREMENT_UNCONFIRMED
        );
        assert_eq!(
            measurement_status(PeerSpeedTestError::Unavailable),
            NOT_FOUND
        );
    }
}
