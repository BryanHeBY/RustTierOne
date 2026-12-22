//! Expose nonblocking host IP queues and retryable port teardown.

use std::{
    net::IpAddr,
    ptr,
    sync::{Arc, Mutex},
    time::Duration,
};

use rusttier::{AddressPrefix, IpPort, IpSender, NetworkConfig, ReceivedIpPacket};
use tokio::{runtime::Runtime, sync::watch};

use crate::snapshots::{RtNetworkSnapshot, RtPrefix};
use crate::types::{
    INVALID_ARGUMENT, NOT_FOUND, OK, PACKET_TOO_LARGE, RtBytes, RtEndpoint, RtResult,
};
use crate::{boundary, read_array};

use super::{PORT_CLOSED, RtRuntime, TIMED_OUT, io_status, lock_status, query, runtime_status};

struct Reader {
    port: IpPort,
    configuration: watch::Receiver<Option<NetworkConfig>>,
    revision: u64,
    terminal: Option<RtResult>,
}

pub struct RtIpPort {
    sender: IpSender,
    reader: Mutex<Reader>,
    executor: Arc<Runtime>,
}

pub struct RtIpPacket(ReceivedIpPacket);

/// The caller keeps the handle live and serializes its destruction.
unsafe fn with_port(
    handle: *const RtIpPort,
    call: impl FnOnce(&RtIpPort) -> Result<(), RtResult>,
) -> RtResult {
    boundary(|| {
        // SAFETY: The caller keeps a non-null handle live.
        call(unsafe { handle.as_ref() }.ok_or(INVALID_ARGUMENT)?)
    })
}

/// The address array remains readable until this call returns.
unsafe fn local_addresses(
    prefixes: *const RtPrefix,
    count: usize,
) -> Result<Option<Vec<AddressPrefix>>, RtResult> {
    if prefixes.is_null() && count == 0 {
        return Ok(None);
    }
    if count > 64 {
        return Err(INVALID_ARGUMENT);
    }
    // SAFETY: The host keeps the memory valid and count bounds the input.
    let prefixes = unsafe { read_array(prefixes, count) }?;
    prefixes
        .iter()
        .map(|prefix| {
            let address = prefix.address.socket()?;
            if address.port() != 0 {
                return Err(INVALID_ARGUMENT);
            }
            Ok(AddressPrefix {
                address: address.ip(),
                prefix_len: prefix.prefix_length,
            })
        })
        .collect::<Result<_, _>>()
        .map(Some)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Runtime_openIpPort(
    handle: *const RtRuntime,
    network: u64,
    prefixes: *const RtPrefix,
    count: usize,
    output: *mut *mut RtIpPort,
) -> RtResult {
    // SAFETY: The caller supplies a valid live handle, address span and output.
    unsafe {
        query(output, || {
            let host = handle.as_ref().ok_or(INVALID_ARGUMENT)?;
            let local = local_addresses(prefixes, count)?;
            let port = host.executor.block_on(async {
                if !host.node.memberships().borrow().contains(&network) {
                    return Err(NOT_FOUND);
                }
                match local {
                    Some(local) => host.node.ip_port_with_local_addresses(network, local).await,
                    None => host.node.ip_port(network).await,
                }
                .map_err(runtime_status)
            })?;
            let configuration = port.configuration();
            Ok(RtIpPort {
                sender: port.sender(),
                reader: Mutex::new(Reader {
                    port,
                    configuration,
                    revision: 1,
                    terminal: None,
                }),
                executor: host.executor.clone(),
            })
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_IpPort_setLocalAddresses(
    handle: *const RtIpPort,
    prefixes: *const RtPrefix,
    count: usize,
) -> RtResult {
    // SAFETY: The caller supplies a live handle and readable address span.
    unsafe {
        with_port(handle, |port| {
            let addresses = local_addresses(prefixes, count)?;
            port.executor
                .block_on(port.sender.set_local_addresses(addresses))
                .map_err(io_status)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_IpPort_enqueue(
    handle: *const RtIpPort,
    packet: RtBytes,
    gateway: *const RtEndpoint,
) -> RtResult {
    // SAFETY: The caller retains its handle, byte span, and optional endpoint for the call.
    unsafe {
        with_port(handle, |port| {
            let (packet, gateway) = packet_input(&packet, gateway)?;
            port.sender
                .try_enqueue_authorized(packet, gateway)
                .map_err(io_status)
        })
    }
}

/// The host keeps the input packet and optional gateway readable.
unsafe fn packet_input(
    packet: &RtBytes,
    gateway: *const RtEndpoint,
) -> Result<(Vec<u8>, Option<IpAddr>), RtResult> {
    if packet.size > u16::MAX as usize + 40 {
        return Err(PACKET_TOO_LARGE);
    }
    // SAFETY: The host lends the optional endpoint and packet bytes.
    let gateway = unsafe { gateway.as_ref() }
        .map(|gateway| {
            let address = gateway.socket()?;
            if address.port() != 0 {
                return Err(INVALID_ARGUMENT);
            }
            Ok(address.ip())
        })
        .transpose()?;
    // SAFETY: The byte span remains valid for this call.
    let packet = unsafe { packet.packet() }?;
    if !matches!(packet.first().map(|byte| byte >> 4), Some(4 | 6)) {
        return Err(INVALID_ARGUMENT);
    }
    Ok((packet.to_vec(), gateway))
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_IpPort_send(
    handle: *const RtIpPort,
    packet: RtBytes,
    gateway: *const RtEndpoint,
    timeout_ms: u32,
) -> RtResult {
    // SAFETY: The caller keeps the handle and inputs valid for the call.
    unsafe {
        with_port(handle, |port| {
            let (packet, gateway) = packet_input(&packet, gateway)?;
            port.executor.block_on(async {
                let send = async {
                    match gateway {
                        Some(gateway) => port.sender.send_via(packet, gateway).await,
                        None => port.sender.send(packet).await,
                    }
                };
                tokio::time::timeout(Duration::from_millis(timeout_ms.into()), send)
                    .await
                    .map_err(|_| TIMED_OUT)?
                    .map_err(io_status)
            })
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_IpPort_tryReceive(
    handle: *const RtIpPort,
    output: *mut *mut RtIpPacket,
) -> RtResult {
    // SAFETY: The handle stays live and output is solely writable by this call.
    unsafe {
        query(output, || {
            let port = handle.as_ref().ok_or(INVALID_ARGUMENT)?;
            let mut reader = port.reader.try_lock().map_err(lock_status)?;
            reader
                .port
                .try_receive_guarded()
                .map(RtIpPacket)
                .map_err(io_status)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_IpPacket_bytes(packet: *const RtIpPacket) -> RtBytes {
    // SAFETY: The caller keeps a non-null packet alive for the view's lifetime.
    unsafe { packet.as_ref() }.map_or(RtBytes::view(&[]), |packet| {
        RtBytes::view(packet.0.packet())
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_IpPacket_isDeliverable(packet: *const RtIpPacket) -> u8 {
    // SAFETY: The caller keeps a non-null packet alive for this call.
    u8::from(unsafe { packet.as_ref() }.is_some_and(|packet| packet.0.is_deliverable()))
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_IpPacket_free(packet: *mut RtIpPacket) {
    if !packet.is_null() {
        // SAFETY: The caller transfers unique packet ownership back to the library.
        drop(unsafe { Box::from_raw(packet) });
    }
}

// The publisher is independent of the C reader mutex. Use has_changed only
// for closure detection. A publish can occur after that check, so consume the
// value and its change flag from one watch guard or we can lose a revision.
fn read_configuration<T: Clone>(
    configuration: &mut watch::Receiver<Option<T>>,
    revision: &mut u64,
) -> Result<Option<T>, RtResult> {
    configuration.has_changed().map_err(|_| PORT_CLOSED)?;
    let observed = configuration.borrow_and_update();
    if observed.has_changed() {
        *revision = revision.saturating_add(1);
    }
    Ok(observed.clone())
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_IpPort_configuration(
    handle: *const RtIpPort,
    revision: *mut u64,
    output: *mut *mut RtNetworkSnapshot,
) -> RtResult {
    if revision.is_null() {
        if !output.is_null() {
            // SAFETY: The caller supplies a writable output slot.
            unsafe { output.write(ptr::null_mut()) };
        }
        return INVALID_ARGUMENT;
    }
    // SAFETY: All output slots are distinct and writable. The caller retains the port.
    unsafe {
        query(output, || {
            let port = handle.as_ref().ok_or(INVALID_ARGUMENT)?;
            let mut reader = port.reader.try_lock().map_err(lock_status)?;
            let Reader {
                configuration,
                revision: local,
                ..
            } = &mut *reader;
            let config = read_configuration(configuration, local)?;
            revision.write(*local);
            let config = config.ok_or(NOT_FOUND)?;
            Ok(RtNetworkSnapshot::new(config))
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_IpPort_requestClose(handle: *const RtIpPort) -> RtResult {
    // SAFETY: The caller keeps the handle alive.
    unsafe {
        with_port(handle, |port| {
            port.reader
                .try_lock()
                .map_err(lock_status)?
                .port
                .request_shutdown();
            Ok(())
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_IpPort_waitClosed(handle: *const RtIpPort, timeout_ms: u32) -> RtResult {
    // SAFETY: The caller keeps the handle alive throughout the wait.
    unsafe {
        with_port(handle, |port| {
            let mut reader = port.reader.try_lock().map_err(lock_status)?;
            if let Some(status) = reader.terminal {
                return (status == OK).then_some(()).ok_or(status);
            }
            let result = port
                .executor
                .block_on(async {
                    tokio::time::timeout(
                        Duration::from_millis(timeout_ms.into()),
                        reader.port.wait_for_shutdown(),
                    )
                    .await
                })
                .map_err(|_| TIMED_OUT)?;
            let status = result.map_or_else(runtime_status, |()| OK);
            reader.terminal = Some(status);
            (status == OK).then_some(()).ok_or(status)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_IpPort_free(handle: *mut RtIpPort) {
    if !handle.is_null() {
        // SAFETY: The caller transfers unique ownership and serializes all uses.
        let _ = boundary(|| {
            drop(unsafe { Box::from_raw(handle) });
            Ok(())
        });
    }
}

#[test]
fn configuration_version_tracks_the_observed_snapshot_and_withdrawal() {
    let (publisher, mut config) = watch::channel(Some(1400));
    let mut revision = 1;
    let mut read = || {
        let snapshot = read_configuration(&mut config, &mut revision);
        (revision, snapshot)
    };
    assert_eq!(read(), (1, Ok(Some(1400))));
    publisher.send_replace(Some(1280));
    assert_eq!(read(), (2, Ok(Some(1280))));
    assert_eq!(read(), (2, Ok(Some(1280))));
    // A coalesced update increments once per observed snapshot, including None.
    publisher.send_replace(Some(1300));
    publisher.send_replace(None);
    assert_eq!(read(), (3, Ok(None)));
    drop(publisher);
    assert_eq!(read(), (3, Err(PORT_CLOSED)));
}
