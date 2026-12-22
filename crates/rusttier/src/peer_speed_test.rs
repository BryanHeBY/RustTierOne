//! Public controls and results for bounded RustTier-to-RustTier path tests.

mod engine;
mod protocol;

use std::fmt;
use std::time::Duration;

use tokio::sync::oneshot;

use crate::RuntimeError;

pub(crate) use engine::Engine;
#[cfg(all(test, feature = "moon-endpoints"))]
pub(crate) use engine::opening_attempt::Attempt as OpeningAttempt;
#[cfg(all(
    test,
    target_os = "linux",
    feature = "moon-endpoints",
    feature = "speed-diagnostics"
))]
pub(crate) use engine::opening_attempt::Terminal as OpeningTerminal;
#[cfg(all(target_os = "android", feature = "speed-diagnostics"))]
pub use engine::{AndroidSequenceCapture, arm_android_sequence};
pub(crate) use protocol::{MAX_MESSAGE, TYPE_ID};

pub(crate) type PeerReply = oneshot::Sender<Result<PeerSpeedTestResult, PeerSpeedTestError>>;
pub(crate) type SupportReply = oneshot::Sender<Result<PeerSpeedTestSupport, PeerSpeedTestError>>;
#[cfg(feature = "moon-endpoints")]
pub(crate) type MoonReply = oneshot::Sender<Result<MoonSpeedTestResult, PeerSpeedTestError>>;

/// Phase of a running, authenticated peer speed test.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerSpeedTestPhase {
    /// Waiting for the transfer handshake.
    Latency,
    /// Measuring payload accepted by the local upload path.
    Upload,
    /// Measuring unique payload received by the local download path.
    Download,
}

/// Bounded local progress telemetry; it does not change the wire protocol.
#[derive(Clone, Copy, Debug)]
pub struct PeerSpeedTestProgress {
    /// The current test phase.
    pub phase: PeerSpeedTestPhase,
    /// Actual elapsed time in this phase.
    pub elapsed: Duration,
    /// Local payload bits per second in the last measurement window.
    pub bits_per_second: Option<f64>,
    /// Running mean idle RTT after independent Ping samples; otherwise handshake RTT.
    pub rtt: Option<Duration>,
    /// Most recent matched RTT under load in this direction, absent for legacy peers.
    pub loaded_rtt: Option<Duration>,
    /// Mean absolute change between consecutive authenticated idle RTT samples.
    pub jitter: Option<Duration>,
}

pub(crate) type ProgressSender = Option<tokio::sync::mpsc::Sender<PeerSpeedTestProgress>>;

/// Optional per-invocation telemetry, separate from the protocol and final status.
///
/// Use a fresh confirmed watch channel initialized with `None` for each run.
/// A terminal error leaves the last authorized phase result available without
/// treating the whole run as successful.
#[derive(Clone, Default)]
pub struct PeerMeasurementObserver {
    /// Best-effort live samples. A full channel never delays the measurement.
    pub progress: Option<tokio::sync::mpsc::Sender<PeerSpeedTestProgress>>,
    /// Latest confirmed aggregate; unfinished transfer directions remain absent.
    /// Copy the value out promptly rather than holding a watch borrow across await.
    pub confirmed: Option<tokio::sync::watch::Sender<Option<PeerMeasurementResult>>>,
}

pub(crate) enum Reply {
    Peer(PeerReply),
    Measurement(MeasurementReply),
    #[cfg(feature = "moon-endpoints")]
    MoonMeasurement(MoonMeasurementReply),
    #[cfg(feature = "moon-endpoints")]
    Moon(MoonReply),
}

impl Reply {
    fn is_closed(&self) -> bool {
        match self {
            Self::Peer(reply) => reply.is_closed(),
            Self::Measurement(reply) => reply.is_closed(),
            #[cfg(feature = "moon-endpoints")]
            Self::MoonMeasurement(reply) => reply.is_closed(),
            #[cfg(feature = "moon-endpoints")]
            Self::Moon(reply) => reply.is_closed(),
        }
    }

    fn fail(self, error: PeerSpeedTestError) {
        match self {
            Self::Measurement(reply) => {
                let _ = reply.send(Err(error));
            }
            #[cfg(feature = "moon-endpoints")]
            Self::MoonMeasurement(reply) => {
                let _ = reply.send(Err(error));
            }
            Self::Peer(reply) => {
                let _ = reply.send(Err(error));
            }
            #[cfg(feature = "moon-endpoints")]
            Self::Moon(reply) => {
                let _ = reply.send(Err(error));
            }
        }
    }
}

/// Time and optional payload limits independently applied to each direction of a test.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerSpeedTestOptions {
    /// Send interval in milliseconds, from 250 through 10,000.
    pub duration_ms: u32,
    /// Maximum application payload bytes per second, from 16 KiB through 2 MiB when nonzero.
    pub max_bytes_per_second: u32,
    /// Maximum application payload in each direction, from 1 KiB through 8 MiB when nonzero.
    pub max_bytes_per_direction: u32,
}

impl Default for PeerSpeedTestOptions {
    fn default() -> Self {
        Self {
            duration_ms: 2_000,
            max_bytes_per_second: 512 * 1024,
            max_bytes_per_direction: 1024 * 1024,
        }
    }
}

impl PeerSpeedTestOptions {
    /// Use only the time budget for each independent measurement.
    pub const fn unpaced(duration_ms: u32) -> Self {
        Self {
            duration_ms,
            max_bytes_per_second: 0,
            max_bytes_per_direction: 0,
        }
    }

    /// Validate an independent measurement (both zero means no artificial rate or byte cap).
    pub fn validate_measurement(self) -> Result<Self, PeerSpeedTestError> {
        if self.is_unpaced() && (250..=10_000).contains(&self.duration_ms) {
            Ok(self)
        } else {
            self.validate()
        }
    }

    fn is_unpaced(self) -> bool {
        self.max_bytes_per_second == 0 && self.max_bytes_per_direction == 0
    }

    /// Set the duration and derive a payload budget at the selected rate.
    /// Applications that want an independent byte cap can override it afterward.
    pub fn with_duration_ms(mut self, duration_ms: u32) -> Self {
        self.duration_ms = duration_ms;
        if self.is_unpaced() {
            return self;
        }
        let paced = u64::from(duration_ms) * u64::from(self.max_bytes_per_second) / 1_000;
        self.max_bytes_per_direction = paced.clamp(1_024, 8 * 1_024 * 1_024) as u32;
        self
    }

    /// Check that a request fits the protocol's time, rate, and volume limits.
    pub fn validate(self) -> Result<Self, PeerSpeedTestError> {
        if (250..=10_000).contains(&self.duration_ms)
            && (16 * 1024..=2 * 1024 * 1024).contains(&self.max_bytes_per_second)
            && (1024..=8 * 1024 * 1024).contains(&self.max_bytes_per_direction)
        {
            Ok(self)
        } else {
            Err(PeerSpeedTestError::InvalidOptions)
        }
    }

    fn duration(self) -> Duration {
        Duration::from_millis(self.duration_ms.into())
    }

    fn packet_limit(self) -> u32 {
        let paced_bytes =
            u64::from(self.duration_ms) * u64::from(self.max_bytes_per_second) / 1_000;
        let bytes = u64::from(self.max_bytes_per_direction).min(paced_bytes);
        (bytes / protocol::PAYLOAD_BYTES as u64) as u32
    }
}

/// Unique application payload delivered during one timed direction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerSpeedTestDirection {
    /// Payload bytes submitted by the sending node.
    /// Sender byte count, or zero when only the receiving window was measured.
    pub bytes_sent: u64,
    /// Payload bytes counted once by the receiving node.
    pub bytes_received: u64,
    /// Full timed window, including backpressure, or time to the final
    /// submission if the volume limit ended the train early. Receiver-only
    /// measurements use the local receive window.
    pub duration: Duration,
}

impl PeerSpeedTestDirection {
    /// Effective application throughput in bits per second.
    pub fn bits_per_second(&self) -> f64 {
        let seconds = self.duration.as_secs_f64();
        if seconds > 0.0 {
            self.bytes_received as f64 * 8.0 / seconds
        } else {
            0.0
        }
    }
}

/// Measurements requested by the initiator. Both sends three independent operations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerMeasurementMode {
    /// Measure authenticated round-trip latency and idle jitter without a payload train.
    Ping,
    /// Measure throughput from the peer to the local node.
    Download,
    /// Measure throughput from the local node to the peer.
    Upload,
    /// Measure latency, then download, then upload on the same selected target.
    Both,
}

/// Results for the operations that the initiator requested.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerMeasurementResult {
    /// Authenticated remote node ID.
    pub peer_id: u64,
    /// Network used for authorization.
    pub network_id: u64,
    /// Mean authenticated idle RTT for Ping or Both; handshake RTT for transfer-only modes.
    pub rtt: Duration,
    /// Idle jitter when enough valid ping samples were collected.
    pub jitter: Option<Duration>,
    /// Local-to-peer throughput, if requested.
    pub upload: Option<PeerSpeedTestDirection>,
    /// Peer-to-local throughput, if requested.
    pub download: Option<PeerSpeedTestDirection>,
}

/// An operation or composed measurement on a selected physical Moon endpoint.
#[cfg(feature = "moon-endpoints")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MoonMeasurementResult {
    /// Selected address and transport.
    pub endpoint: crate::ResolvedMoonEndpoint,
    /// Bound local UDP socket or attached TCP stream identifier.
    pub local_socket: i64,
    /// Results for the requested operations.
    pub measurement: PeerMeasurementResult,
}

pub(crate) type MeasurementReply =
    oneshot::Sender<Result<PeerMeasurementResult, PeerSpeedTestError>>;
#[cfg(feature = "moon-endpoints")]
pub(crate) type MoonMeasurementReply =
    oneshot::Sender<Result<MoonMeasurementResult, PeerSpeedTestError>>;

/// Completed measurement over the path currently used by the ZeroTier core.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerSpeedTestResult {
    /// Authenticated remote node ID.
    pub peer_id: u64,
    /// Shared virtual network used to authorize the test.
    pub network_id: u64,
    /// Round-trip time of the authenticated handshake, including any retry.
    pub rtt: Duration,
    /// Transfer from the local node to the peer.
    pub upload: PeerSpeedTestDirection,
    /// Transfer from the peer to the local node.
    pub download: PeerSpeedTestDirection,
}

/// Authenticated response to a capability check that sends no throughput data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerSpeedTestSupport {
    /// The peer has enabled its responder and verified the caller's network authorization.
    Confirmed {
        /// The responder includes exact Moon endpoint tests. An individual endpoint may be unavailable.
        moon_endpoint: bool,
    },
    /// No valid reply arrived within the deadline. A later check may succeed.
    Unconfirmed,
}

/// Select a physical Moon address and the shared network that authorizes a speed test.
#[cfg(feature = "moon-endpoints")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MoonSpeedTestTarget {
    /// Installed, signed Moon world ID.
    pub world: u64,
    /// Authenticated Moon root node ID.
    pub root: u64,
    /// Selected resolved address and port.
    pub address: std::net::SocketAddr,
    /// Virtual network on which both nodes hold current address credentials.
    pub network_id: u64,
}

/// Completed bidirectional measurement on the selected physical Moon endpoint.
#[cfg(feature = "moon-endpoints")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MoonSpeedTestResult {
    /// Selected address and transport.
    pub endpoint: crate::ResolvedMoonEndpoint,
    /// Bound local UDP socket or attached TCP stream identifier.
    pub local_socket: i64,
    /// Authenticated round-trip time and transfer measurements.
    pub measurement: PeerSpeedTestResult,
}

/// A measurement could not start or complete.
#[derive(Debug)]
pub enum PeerSpeedTestError {
    /// A limit or requested identity falls outside the supported range.
    InvalidOptions,
    /// Either node lacks the locally verifiable shared-network authorization.
    Unauthorized,
    /// The local measurement slot or capability request budget is unavailable.
    Busy,
    /// The peer did not negotiate the test protocol before the handshake timed out.
    Unavailable,
    /// No authenticated independent operation completed negotiation before the deadline.
    MeasurementUnconfirmed,
    /// A negotiated transfer failed to complete before its deadline.
    Timeout,
    /// The remote node canceled or stopped responding to the active test.
    Cancelled,
    /// The local node or its transport could not execute the operation.
    Runtime(RuntimeError),
}

impl fmt::Display for PeerSpeedTestError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidOptions => formatter.write_str("invalid peer speed test options"),
            Self::Unauthorized => formatter.write_str("no authorized shared network for peer test"),
            Self::Busy => formatter.write_str("the local peer test slot is busy"),
            Self::Unavailable => formatter.write_str("peer speed test protocol is unavailable"),
            Self::MeasurementUnconfirmed => formatter.write_str(
                "could not confirm that the peer supports independent measurements; update the peer or retry",
            ),
            Self::Timeout => formatter.write_str("peer speed test timed out"),
            Self::Cancelled => formatter.write_str("peer speed test canceled"),
            Self::Runtime(error) => fmt::Display::fmt(error, formatter),
        }
    }
}

impl std::error::Error for PeerSpeedTestError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        if let Self::Runtime(error) = self {
            Some(error)
        } else {
            None
        }
    }
}

impl From<RuntimeError> for PeerSpeedTestError {
    fn from(value: RuntimeError) -> Self {
        Self::Runtime(value)
    }
}
