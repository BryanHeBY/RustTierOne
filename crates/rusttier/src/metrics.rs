//! Export protocol and transport counters in the Prometheus exposition format.

use std::ffi::c_void;
use std::slice;

use rusttier_sys as ffi;

use crate::Error;

/// Cumulative underlay bytes counted by the host that owns the sockets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransportMetrics {
    /// Total bytes received through underlay UDP sockets.
    pub udp_received: u64,
    /// Total bytes sent through underlay UDP sockets.
    pub udp_sent: u64,
    /// Total bytes received through underlay TCP transports.
    pub tcp_received: u64,
    /// Total bytes sent through underlay TCP transports.
    pub tcp_sent: u64,
}

/// Serialize client metrics in the Prometheus text format. Protocol counters
/// are process-wide and include every native node in the process.
pub fn export_metrics(transport: TransportMetrics) -> Result<Vec<u8>, Error> {
    let transport = ffi::ZT_RustTier_TransportMetrics {
        udpReceived: transport.udp_received,
        udpSent: transport.udp_sent,
        tcpReceived: transport.tcp_received,
        tcpSent: transport.tcp_sent,
    };
    let mut output = Vec::new();
    // SAFETY: Both arguments live for the duration of the call. The native
    // serializer passes a borrowed buffer to the callback synchronously.
    let result = unsafe {
        ffi::ZT_RustTier_exportMetrics(
            &transport,
            std::ptr::from_mut(&mut output).cast(),
            Some(collect),
        )
    };
    if result == ffi::ZT_RESULT_OK {
        Ok(output)
    } else {
        Err(Error::Core(result))
    }
}

unsafe extern "C" fn collect(output: *mut c_void, text: *const u8, length: usize) {
    // SAFETY: The export call supplied the vector and the native buffer remains
    // live until the callback returns.
    unsafe { &mut *output.cast::<Vec<u8>>() }
        .extend_from_slice(unsafe { slice::from_raw_parts(text, length) });
}
