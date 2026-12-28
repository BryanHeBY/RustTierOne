//! Send bounded peer path measurements through the local management API.

use std::error::Error;
use std::net::SocketAddr;
use std::time::Duration;

use http_body_util::BodyExt;
use hyper::header::{ACCEPT, CONTENT_TYPE, HeaderValue};
use hyper::{Method, StatusCode, body::Bytes};
use serde::{Deserialize, Serialize};

use crate::{ManagementClient, success_body};

const RESPONDER_PATH: &str = "/config/peer-speed-test-responder";
const MEASUREMENT_TIMEOUT: Duration = Duration::from_secs(60);

/// Persistent local policy for accepting incoming speed tests.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SpeedTestResponderSetting {
    /// Permit incoming tests subject to shared-network authentication and limits.
    pub enabled: bool,
}

impl ManagementClient {
    /// Read the local responder policy, or return none for an older daemon.
    pub async fn peer_speed_test_responder(
        &self,
    ) -> Result<Option<SpeedTestResponderSetting>, Box<dyn Error>> {
        let response = self
            .send(self.request(Method::GET, RESPONDER_PATH, None)?)
            .await?;
        if matches!(
            response.status(),
            StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
        ) {
            return Ok(None);
        }
        let body = success_body(response).await?;
        Ok(Some(serde_json::from_slice(&body)?))
    }

    /// Persist and apply the local responder policy without changing network credentials.
    pub async fn set_peer_speed_test_responder(
        &self,
        enabled: bool,
    ) -> Result<SpeedTestResponderSetting, Box<dyn Error>> {
        let body = Bytes::from(serde_json::to_vec(&SpeedTestResponderSetting { enabled })?);
        let request = self.request(Method::PATCH, RESPONDER_PATH, Some(body))?;
        let body = self.request_success(request).await?;
        Ok(serde_json::from_slice(&body)?)
    }
}

/// A peer speed test and optional limits overriding the service defaults.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct PeerSpeedTestRequest {
    /// ID of the authorized network shared with this peer.
    pub network_id: Option<String>,
    /// Desired transfer duration in milliseconds for each direction.
    pub duration_ms: Option<u32>,
    /// Optional transfer-rate cap in bytes per second. With both caps omitted, independent tests are unpaced.
    pub max_bytes_per_second: Option<u32>,
    /// Optional cap on the number of payload bytes transferred in one direction.
    pub max_bytes_per_direction: Option<u32>,
}

/// Select one approved Moon endpoint and optionally one of its resolved addresses.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct MoonSpeedTestRequest {
    /// The identity of the root serving the endpoint.
    pub root: String,
    /// Full udp:// or tcp:// endpoint from the Moon definition.
    pub endpoint: String,
    /// A specific current resolution of the endpoint.
    pub address: Option<SocketAddr>,
    /// Shared-network authorization and traffic limits.
    #[serde(default)]
    pub options: PeerSpeedTestRequest,
}

/// The concrete physical address measured for a Moon.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MoonSpeedTestEndpoint {
    /// World ID of the trusted Moon definition.
    pub moon_id: String,
    /// Configured endpoint URL, including transport and port.
    pub endpoint: String,
    /// Actual physical address used for both directions.
    pub address: SocketAddr,
}

/// Physical UDP path used for a single Moon measurement or authentication attempt.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MoonMeasurementPath {
    /// Exact address and port from the approved endpoint resolution.
    pub remote: SocketAddr,
    /// Egress interface when available from the socket binding.
    pub interface: Option<String>,
    /// Address and port of the existing daemon socket.
    pub local: SocketAddr,
    /// Daemon-local socket identifier, valid for this binding only.
    pub socket_id: i64,
}

/// Metadata from the daemon for one independent Moon measurement.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MoonMeasurementDiagnostics {
    /// Number of eligible address and socket pairs.
    pub candidate_count: usize,
    /// Number of authentication attempts made.
    pub attempted_count: usize,
    /// Last attempted pair. This does not imply that the root authenticated.
    pub attempted_path: Option<MoonMeasurementPath>,
    /// Authenticated path pinned for measurement, if one was established.
    pub selected_path: Option<MoonMeasurementPath>,
    /// Last control or transfer stage reached, even if no progress was emitted.
    pub stage: String,
    /// Machine-readable terminal reason, separate from the legacy outcome.
    pub reason: String,
}

/// Specific path failures which the legacy measurement outcome cannot represent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MoonMeasurementFailure {
    /// The selected endpoint could not be resolved.
    ResolveFailed,
    /// The peer explicitly does not support the operation.
    Unsupported,
    /// No permitted socket can reach the endpoint.
    NoDirectPath,
    /// No candidate received an authenticated reply from the selected root.
    PathAuthenticationFailed,
    /// The pinned socket or its underlay became invalid.
    PathChanged,
    /// No reply arrived before the handshake deadline.
    HandshakeTimeout,
    /// The peer did not confirm the handshake. This does not prove lack of support.
    HandshakeUnconfirmed,
    /// The data phase could not produce a complete report.
    TransferFailed,
}

impl MoonMeasurementDiagnostics {
    /// Use the normal outcome for other failures and older or unknown reason codes.
    pub fn path_failure(&self) -> Option<MoonMeasurementFailure> {
        use MoonMeasurementFailure::*;
        Some(match self.reason.as_str() {
            "resolve-failed" => ResolveFailed,
            "unsupported" => Unsupported,
            "no-direct-path" => NoDirectPath,
            "path-authentication-failed" => PathAuthenticationFailed,
            "path-changed" => PathChanged,
            "handshake-timeout" => HandshakeTimeout,
            "handshake-unconfirmed" => HandshakeUnconfirmed,
            "transfer-failed" => TransferFailed,
            _ => return None,
        })
    }
}

impl MoonMeasurementFailure {
    /// Human-readable English explanation shared by the CLI and desktop clients.
    pub fn message(self) -> &'static str {
        match self {
            Self::ResolveFailed => "Could not resolve the Moon endpoint.",
            Self::Unsupported => "The Moon does not support independent measurements.",
            Self::NoDirectPath => "No eligible direct path to the Moon endpoint.",
            Self::PathAuthenticationFailed => {
                "Could not authenticate the Moon on any attempted path."
            }
            Self::PathChanged => "The selected Moon path changed or became unavailable.",
            Self::HandshakeTimeout => "The Moon measurement handshake timed out.",
            Self::HandshakeUnconfirmed => "The Moon did not confirm the measurement handshake.",
            Self::TransferFailed => "The Moon data transfer failed.",
        }
    }
}

/// Terminal observation from a management request, including optional extensions.
#[derive(Debug, Deserialize, PartialEq)]
pub struct MeasurementResult<R = PeerMeasurementReply> {
    /// Authoritative outcome, including the report on success.
    #[serde(flatten)]
    pub reply: R,
    /// Independently confirmed transfers retained on permitted partial failures.
    pub confirmed: Option<PeerMeasurementReport>,
    /// Only present for Moon tests on services with path diagnostics.
    pub diagnostics: Option<MoonMeasurementDiagnostics>,
}

impl<R> MeasurementResult<R> {
    /// A local outcome without a daemon receipt, for example on cancellation.
    pub fn new(reply: R) -> Self {
        Self {
            reply,
            confirmed: None,
            diagnostics: None,
        }
    }
}

/// One direction's bounded transfer and delivered throughput.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerSpeedTestTransfer {
    /// Application payload bytes received at the destination.
    pub bytes_received: u64,
    /// Application payload bytes sent by the origin; zero when only the receiving window was measured.
    pub bytes_sent: u64,
    /// Length of the measurement window, in milliseconds.
    pub duration_ms: f64,
    /// Delivered application payload bits per second.
    pub bits_per_second: f64,
}

/// A completed measurement on the currently selected route to this peer.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerSpeedTestReport {
    /// Peer node ID.
    pub peer_id: String,
    /// Network ID that authorized the operation.
    pub network_id: String,
    /// Authenticated round trip in milliseconds.
    pub rtt_ms: f64,
    /// Local-to-remote transfer.
    pub upload: PeerSpeedTestTransfer,
    /// Remote-to-local transfer.
    pub download: PeerSpeedTestTransfer,
    /// Physical route when the measurement targeted a Moon endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moon_endpoint: Option<MoonSpeedTestEndpoint>,
}

/// A measurement result or the reason it could not complete.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "outcome", rename_all = "kebab-case")]
pub enum PeerSpeedTestReply {
    /// Both directions completed.
    Complete {
        /// Latency and transfer measurements.
        report: PeerSpeedTestReport,
    },
    /// No known shared network could be selected automatically.
    SharedNetworkRequired,
    /// The selected network did not authorize both nodes.
    Unauthorized,
    /// A test is already using the available capacity.
    Busy,
    /// The test or remote responder is unavailable.
    Unavailable,
    /// The handshake or transfer timed out.
    TimedOut,
    /// The operation was cancelled.
    Cancelled,
    /// One or more requested measurement limits are invalid.
    InvalidOptions,
}

/// Which operations the client should run; the responder never receives this plan.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PeerMeasurementMode {
    /// Measure authenticated latency and jitter only.
    Ping,
    /// Measure only peer-to-local throughput.
    Download,
    /// Measure only local-to-peer throughput.
    Upload,
    /// Measure latency, then download, then upload.
    #[default]
    Both,
}

/// A measurement with only the requested transfer directions.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerMeasurementReport {
    /// Authenticated peer ID.
    pub peer_id: String,
    /// Authorized network ID.
    pub network_id: String,
    /// Authenticated RTT in milliseconds.
    pub rtt_ms: f64,
    /// Idle RTT variation, if enough samples were measured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jitter_ms: Option<f64>,
    /// Local-to-peer transfer, if requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload: Option<PeerSpeedTestTransfer>,
    /// Peer-to-local transfer, if requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download: Option<PeerSpeedTestTransfer>,
    /// Exact physical Moon endpoint, if requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moon_endpoint: Option<MoonSpeedTestEndpoint>,
}

/// A measurement result or the reason it could not complete.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "outcome", rename_all = "kebab-case")]
pub enum PeerMeasurementReply {
    /// The requested measurement completed.
    Complete {
        /// Latency and transfer measurements.
        report: Box<PeerMeasurementReport>,
    },
    /// No known shared network could be selected automatically.
    SharedNetworkRequired,
    /// The selected network did not authorize both nodes.
    Unauthorized,
    /// A test is already using the available capacity.
    Busy,
    /// The test or remote responder is unavailable.
    Unavailable,
    /// The peer did not confirm support for independent operations.
    MeasurementUnconfirmed,
    /// The handshake or transfer timed out.
    TimedOut,
    /// The operation was cancelled.
    Cancelled,
    /// One or more requested measurement limits are invalid.
    InvalidOptions,
}

impl PeerMeasurementReply {
    /// Whether an earlier, independently confirmed transfer may accompany
    /// this failure. Never release live samples on cancellation or revocation.
    pub fn allows_partial(&self) -> bool {
        matches!(self, Self::TimedOut | Self::MeasurementUnconfirmed)
    }
}

fn finite_nonnegative(value: Option<f64>) -> Option<f64> {
    value.filter(|number| number.is_finite() && *number >= 0.0)
}

/// Select the displayed latency or jitter metric using one authoritative rule across clients:
/// once settled (terminal), never promote provisional live observations onto panels or terminal summaries.
pub fn displayed_metric(confirmed: Option<f64>, live: Option<f64>, settled: bool) -> Option<f64> {
    finite_nonnegative(confirmed)
        .or_else(|| (!settled).then_some(finite_nonnegative(live)).flatten())
}

/// Select the displayed transfer rate using the same authoritative-first rule as [`displayed_metric`].
pub fn displayed_rate(confirmed: Option<f64>, live: Option<f64>, settled: bool) -> Option<f64> {
    displayed_metric(confirmed, live, settled)
}

/// Opt-in content type for the live local management stream.
pub const SPEED_TEST_STREAM_CONTENT_TYPE: &str = "application/x-ndjson";

/// Phase of the locally measured path.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PeerSpeedTestPhase {
    /// Waiting for the authenticated handshake.
    Latency,
    /// Measuring local payload submitted for sending.
    Upload,
    /// Measuring unique payload received locally.
    Download,
}

/// A best-effort rate or latency observation, not a final transfer report.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerSpeedTestProgress {
    /// Current measurement phase.
    pub phase: PeerSpeedTestPhase,
    /// Actual elapsed time in that phase, in milliseconds.
    pub elapsed_ms: f64,
    /// Locally observed rate in the last window; absent before a sample.
    pub bits_per_second: Option<f64>,
    /// Authenticated RTT in milliseconds, absent until available.
    pub rtt_ms: Option<f64>,
    /// Most recent authenticated RTT measured under the current transfer load.
    #[serde(default)]
    pub loaded_latency_ms: Option<f64>,
    /// Measured variation of idle RTT samples; absent on older daemons.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jitter_ms: Option<f64>,
}

/// One newline-delimited frame returned to an opt-in local management client.
#[derive(Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "event", rename_all = "kebab-case")]
pub enum MeasurementEvent<R> {
    /// A nonterminal progress observation.
    Progress {
        /// Measured values and active phase.
        sample: PeerSpeedTestProgress,
    },
    /// The existing bounded API response, exactly once.
    Result {
        /// The authoritative final result.
        reply: R,
    },
    /// The status a JSON caller would have received.
    Error {
        /// HTTP error status associated with the aborted measurement.
        status: u16,
    },
}

/// Live response frame for the original compatibility endpoint.
pub type PeerSpeedTestEvent = MeasurementEvent<PeerSpeedTestReply>;

/// Live response frame for the client-controlled measurement endpoint.
pub type PeerMeasurementEvent = MeasurementEvent<PeerMeasurementReply>;

/// The result of a lightweight, authenticated peer capability exchange.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum PeerSpeedTestSupport {
    /// The peer confirmed that it can respond to a speed test.
    Confirmed {
        /// The peer also supports exact physical Moon endpoint tests.
        #[serde(rename = "moonEndpoint")]
        moon_endpoint: bool,
    },
    /// The peer did not confirm support before the request deadline.
    Unconfirmed,
    /// The daemon could not infer a locally certified shared network.
    SharedNetworkRequired,
    /// The local node could not verify shared-network authorization.
    Unauthorized,
    /// All capability check slots are in use.
    Busy,
}

impl ManagementClient {
    /// Check a peer's advertised support without sending measurement traffic.
    pub async fn peer_speed_test_support(
        &self,
        peer: &str,
        network: Option<&str>,
    ) -> Result<PeerSpeedTestSupport, Box<dyn Error>> {
        if peer.len() != 10 || !peer.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("invalid peer ID".into());
        }
        let path = format!("/peer/{peer}/speed-test/support");
        let body = Bytes::from(serde_json::to_vec(
            &serde_json::json!({"networkId": network}),
        )?);
        let request = self.request(Method::POST, &path, Some(body))?;
        let result = self.request_success(request).await?;
        Ok(serde_json::from_slice(&result)?)
    }

    /// Test the currently selected route to a peer using a shared authorized network.
    pub async fn peer_speed_test(
        &self,
        peer: &str,
        options: &PeerSpeedTestRequest,
    ) -> Result<PeerSpeedTestReply, Box<dyn Error>> {
        if peer.len() != 10 || !peer.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("invalid peer ID".into());
        }
        self.speed_test(&format!("/peer/{peer}/speed-test"), options)
            .await
    }

    /// Measure one configured Moon endpoint without changing or falling back to another route.
    pub async fn moon_speed_test(
        &self,
        moon: &str,
        request: &MoonSpeedTestRequest,
    ) -> Result<PeerSpeedTestReply, Box<dyn Error>> {
        if !matches!(moon.len(), 10 | 16) || !moon.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("invalid Moon ID".into());
        }
        self.speed_test(&format!("/moon/{moon}/speed-test"), request)
            .await
    }

    /// Request progress for a normal peer; older daemons return only the final JSON.
    pub async fn peer_speed_test_with_progress(
        &self,
        peer: &str,
        options: &PeerSpeedTestRequest,
        on_progress: impl FnMut(PeerSpeedTestProgress),
    ) -> Result<PeerSpeedTestReply, Box<dyn Error>> {
        if peer.len() != 10 || !peer.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("invalid peer ID".into());
        }
        self.speed_test_stream(
            &format!("/peer/{peer}/speed-test"),
            options,
            on_progress,
            None,
        )
        .await
    }

    /// Request progress on exactly one physical Moon endpoint.
    pub async fn moon_speed_test_with_progress(
        &self,
        moon: &str,
        request: &MoonSpeedTestRequest,
        on_progress: impl FnMut(PeerSpeedTestProgress),
    ) -> Result<PeerSpeedTestReply, Box<dyn Error>> {
        if !matches!(moon.len(), 10 | 16) || !moon.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("invalid Moon ID".into());
        }
        self.speed_test_stream(
            &format!("/moon/{moon}/speed-test"),
            request,
            on_progress,
            None,
        )
        .await
    }

    /// Run a client-selected measurement plan over the current peer path.
    pub async fn peer_measurement(
        &self,
        peer: &str,
        options: &PeerSpeedTestRequest,
        mode: PeerMeasurementMode,
    ) -> Result<PeerMeasurementReply, Box<dyn Error>> {
        self.peer_measurement_with_progress(peer, options, mode, |_| {})
            .await
    }

    /// Run a client-selected measurement plan over one configured Moon endpoint.
    pub async fn moon_measurement(
        &self,
        moon: &str,
        options: &MoonSpeedTestRequest,
        mode: PeerMeasurementMode,
    ) -> Result<PeerMeasurementReply, Box<dyn Error>> {
        self.moon_measurement_with_progress(moon, options, mode, |_| {})
            .await
    }

    /// Run a client-selected peer measurement and report live observations.
    pub async fn peer_measurement_with_progress(
        &self,
        peer: &str,
        options: &PeerSpeedTestRequest,
        mode: PeerMeasurementMode,
        on_progress: impl FnMut(PeerSpeedTestProgress),
    ) -> Result<PeerMeasurementReply, Box<dyn Error>> {
        self.peer_measurement_with_partial(peer, options, mode, on_progress)
            .await
            .map(|(reply, _)| reply)
    }

    /// Retain independently confirmed transfers if a later phase times out or is unconfirmed.
    pub async fn peer_measurement_with_partial(
        &self,
        peer: &str,
        options: &PeerSpeedTestRequest,
        mode: PeerMeasurementMode,
        on_progress: impl FnMut(PeerSpeedTestProgress),
    ) -> Result<(PeerMeasurementReply, Option<PeerMeasurementReport>), Box<dyn Error>> {
        self.peer_measurement_with_diagnostics(peer, options, mode, on_progress)
            .await
            .map(|result| (result.reply, result.confirmed))
    }

    /// Return the terminal receipt with confirmed transfers and available path diagnostics.
    pub async fn peer_measurement_with_diagnostics(
        &self,
        peer: &str,
        options: &PeerSpeedTestRequest,
        mode: PeerMeasurementMode,
        on_progress: impl FnMut(PeerSpeedTestProgress),
    ) -> Result<MeasurementResult, Box<dyn Error>> {
        if peer.len() != 10 || !peer.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("invalid peer ID".into());
        }
        self.measurement_with_diagnostics(
            &format!("/peer/{peer}/measurement"),
            options,
            mode,
            on_progress,
        )
        .await
    }

    /// Run a client-selected Moon measurement and report live observations.
    pub async fn moon_measurement_with_progress(
        &self,
        moon: &str,
        options: &MoonSpeedTestRequest,
        mode: PeerMeasurementMode,
        on_progress: impl FnMut(PeerSpeedTestProgress),
    ) -> Result<PeerMeasurementReply, Box<dyn Error>> {
        self.moon_measurement_with_partial(moon, options, mode, on_progress)
            .await
            .map(|(reply, _)| reply)
    }

    /// Retain independently confirmed transfers if a later phase times out or is unconfirmed.
    pub async fn moon_measurement_with_partial(
        &self,
        moon: &str,
        options: &MoonSpeedTestRequest,
        mode: PeerMeasurementMode,
        on_progress: impl FnMut(PeerSpeedTestProgress),
    ) -> Result<(PeerMeasurementReply, Option<PeerMeasurementReport>), Box<dyn Error>> {
        self.moon_measurement_with_diagnostics(moon, options, mode, on_progress)
            .await
            .map(|result| (result.reply, result.confirmed))
    }

    /// Return the terminal receipt with confirmed transfers and available path diagnostics.
    pub async fn moon_measurement_with_diagnostics(
        &self,
        moon: &str,
        options: &MoonSpeedTestRequest,
        mode: PeerMeasurementMode,
        on_progress: impl FnMut(PeerSpeedTestProgress),
    ) -> Result<MeasurementResult, Box<dyn Error>> {
        if !matches!(moon.len(), 10 | 16) || !moon.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("invalid Moon ID".into());
        }
        self.measurement_with_diagnostics(
            &format!("/moon/{moon}/measurement"),
            options,
            mode,
            on_progress,
        )
        .await
    }

    async fn measurement_with_diagnostics(
        &self,
        path: &str,
        options: &impl Serialize,
        mode: PeerMeasurementMode,
        on_progress: impl FnMut(PeerSpeedTestProgress),
    ) -> Result<MeasurementResult, Box<dyn Error>> {
        let mut result = self.speed_test_stream_with_budget::<PeerMeasurementReply>(
            path,
            &serde_json::json!({"mode": mode, "request": options}),
            on_progress,
            Some("the local service does not support client-controlled measurement; update the local service"),
            MEASUREMENT_TIMEOUT,
        ).await?;
        result.confirmed = result.confirmed.filter(|report| {
            result.reply.allows_partial() && (report.download.is_some() || report.upload.is_some())
        });
        Ok(result)
    }

    async fn speed_test_stream<R: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        options: &impl Serialize,
        on_progress: impl FnMut(PeerSpeedTestProgress),
        unsupported: Option<&'static str>,
    ) -> Result<R, Box<dyn Error>> {
        self.speed_test_stream_with_budget(
            path,
            options,
            on_progress,
            unsupported,
            MEASUREMENT_TIMEOUT,
        )
        .await
        .map(|result| result.reply)
    }

    async fn speed_test_stream_with_budget<R: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        options: &impl Serialize,
        mut on_progress: impl FnMut(PeerSpeedTestProgress),
        unsupported: Option<&'static str>,
        budget: Duration,
    ) -> Result<MeasurementResult<R>, Box<dyn Error>> {
        let data = Bytes::from(serde_json::to_vec(options)?);
        let mut request = self.request(Method::POST, path, Some(data))?;
        request.headers_mut().insert(
            ACCEPT,
            HeaderValue::from_static(SPEED_TEST_STREAM_CONTENT_TYPE),
        );

        // The HTTP transport has an idle timeout, not a total measurement
        // timeout. Include response headers and both body formats in one budget.
        tokio::time::timeout(budget, async {
            let response = self.send(request).await?;
            if response.status() == StatusCode::NOT_FOUND
                && let Some(message) = unsupported
            {
                return Err(message.into());
            }
            if !response.status().is_success()
                || response
                    .headers()
                    .get(CONTENT_TYPE)
                    .and_then(|header| header.to_str().ok())
                    != Some(SPEED_TEST_STREAM_CONTENT_TYPE)
            {
                let data = crate::success_body(response).await?;
                return Ok(serde_json::from_slice(&data)?);
            }

            read_progress(response.into_body(), &mut on_progress).await
        })
        .await
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "speed test stream did not return a final result in time",
            )
        })?
    }

    async fn speed_test(
        &self,
        path: &str,
        options: &impl Serialize,
    ) -> Result<PeerSpeedTestReply, Box<dyn Error>> {
        let body = Bytes::from(serde_json::to_vec(options)?);
        let request = self.request(Method::POST, path, Some(body))?;
        let result = self.request_success(request).await?;
        Ok(serde_json::from_slice(&result)?)
    }
}

async fn read_progress<B, R: serde::de::DeserializeOwned>(
    mut body: B,
    mut on_progress: impl FnMut(PeerSpeedTestProgress),
) -> Result<MeasurementResult<R>, Box<dyn Error>>
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
    B::Error: Error + 'static,
{
    let mut stream = ProgressFrames::<R>::default();
    while let Some(frame) = body.frame().await {
        if let Ok(chunk) = frame?.into_data() {
            stream.feed(&chunk, &mut on_progress)?;
            if stream.result.is_some() {
                return stream.finish_with_partial();
            }
        }
    }
    stream.finish_with_partial()
}

// Both ends are deliberately bounded even when a daemon sends pathological frames.
const MAX_STREAM_BYTES: usize = 128 * 1024;
const MAX_FRAME_BYTES: usize = 8 * 1024;

// Keep the existing public event shape intact. Older clients ignore fields
// added to a result frame, and older daemons omit these optional fields.
#[derive(Deserialize)]
#[serde(tag = "event", rename_all = "camelCase")]
enum ReceivedMeasurementEvent<R> {
    Progress {
        sample: PeerSpeedTestProgress,
    },
    Result {
        reply: R,
        confirmed: Option<Box<PeerMeasurementReport>>,
        diagnostics: Option<Box<MoonMeasurementDiagnostics>>,
    },
    Error {
        status: u16,
    },
}

struct ProgressFrames<R = PeerSpeedTestReply> {
    current: Vec<u8>,
    total: usize,
    result: Option<MeasurementResult<R>>,
}

impl<R> Default for ProgressFrames<R> {
    fn default() -> Self {
        Self {
            current: Vec::new(),
            total: 0,
            result: None,
        }
    }
}

impl<R: serde::de::DeserializeOwned> ProgressFrames<R> {
    fn feed(
        &mut self,
        data: &[u8],
        mut on_progress: impl FnMut(PeerSpeedTestProgress),
    ) -> Result<(), Box<dyn Error>> {
        self.total = self.total.saturating_add(data.len());
        if self.total > MAX_STREAM_BYTES {
            return Err("speed test stream exceeds the response limit".into());
        }
        for part in data.split_inclusive(|&byte| byte == b'\n') {
            if self.result.is_some() {
                return Err("unexpected data after speed test result".into());
            }
            if self.current.len() + part.len() > MAX_FRAME_BYTES {
                return Err("oversized speed test frame".into());
            }
            self.current.extend_from_slice(part);
            if part.last() != Some(&b'\n') {
                continue;
            }
            let event = serde_json::from_slice(&self.current)?;
            self.current.clear();
            match event {
                ReceivedMeasurementEvent::Progress { sample } => on_progress(sample),
                ReceivedMeasurementEvent::Result {
                    reply,
                    confirmed,
                    diagnostics,
                } => {
                    self.result = Some(MeasurementResult {
                        reply,
                        confirmed: confirmed.map(|report| *report),
                        diagnostics: diagnostics.map(|metadata| *metadata),
                    });
                }
                ReceivedMeasurementEvent::Error { status } => {
                    let status = StatusCode::from_u16(status)?;
                    return Err(format!("daemon returned HTTP {status}").into());
                }
            }
        }
        Ok(())
    }

    #[cfg(test)]
    fn finish(self) -> Result<R, Box<dyn Error>> {
        self.finish_with_partial().map(|result| result.reply)
    }

    fn finish_with_partial(self) -> Result<MeasurementResult<R>, Box<dyn Error>> {
        if !self.current.is_empty() {
            return Err("incomplete speed test frame".into());
        }
        self.result
            .ok_or_else(|| "speed test ended without a final result".into())
    }
}

#[cfg(test)]
mod progress_tests {
    use super::*;

    #[test]
    fn moon_authentication_failure_is_reported_without_progress_or_selected_socket() {
        let data = br#"{"event":"result","reply":{"outcome":"measurement-unconfirmed"},"diagnostics":{"stage":"verify-endpoint","reason":"path-authentication-failed","candidateCount":3,"attemptedCount":2,"attemptedPath":{"interface":"test0","socketId":7,"local":"[2001:db8::1]:41001","remote":"[2001:db8::2]:9993"},"selectedPath":null}}
"#;
        let mut frames = ProgressFrames::<PeerMeasurementReply>::default();
        for chunk in data.chunks(7) {
            frames
                .feed(chunk, |_| panic!("no progress expected"))
                .unwrap();
        }
        let result = frames.finish_with_partial().unwrap();
        assert_eq!(result.reply, PeerMeasurementReply::MeasurementUnconfirmed);
        assert!(result.confirmed.is_none());
        let diagnostics = result.diagnostics.unwrap();
        assert_eq!(
            diagnostics.path_failure(),
            Some(MoonMeasurementFailure::PathAuthenticationFailed)
        );
        assert_eq!(
            (diagnostics.candidate_count, diagnostics.attempted_count),
            (3, 2)
        );
        assert!(diagnostics.selected_path.is_none());
        let path = diagnostics.attempted_path.unwrap();
        assert_eq!(path.interface.as_deref(), Some("test0"));
        assert_eq!(path.socket_id, 7);
        assert_eq!(path.remote, "[2001:db8::2]:9993".parse().unwrap());
    }

    #[test]
    fn nonstream_receipts_keep_new_path_metadata_and_old_daemons_still_work() {
        let old: MeasurementResult = serde_json::from_str(r#"{"outcome":"busy"}"#).unwrap();
        assert_eq!(old, MeasurementResult::new(PeerMeasurementReply::Busy));

        let new: MeasurementResult = serde_json::from_str(
            r#"{"outcome":"timed-out","diagnostics":{"stage":"handshake","reason":"handshake-timeout","candidateCount":4,"attemptedCount":1,"selectedPath":{"socketId":2,"local":"192.0.2.1:1234","remote":"192.0.2.2:9993"}}}"#,
        ).unwrap();
        assert_eq!(new.reply, PeerMeasurementReply::TimedOut);
        let diagnostics = new.diagnostics.unwrap();
        assert_eq!(
            diagnostics.path_failure(),
            Some(MoonMeasurementFailure::HandshakeTimeout)
        );
        let path = diagnostics.selected_path.unwrap();
        assert_eq!(path.local, "192.0.2.1:1234".parse().unwrap());
        assert!(path.interface.is_none());
    }

    #[test]
    fn displayed_metric_and_rate_never_promote_live_samples_once_settled() {
        assert_eq!(displayed_metric(None, Some(2.5), false), Some(2.5));
        assert_eq!(displayed_metric(None, Some(2.5), true), None);
        assert_eq!(displayed_metric(Some(1.2), Some(2.5), false), Some(1.2));
        assert_eq!(displayed_metric(Some(1.2), Some(2.5), true), Some(1.2));
        assert_eq!(displayed_metric(None, Some(-1.0), false), None);
        assert_eq!(
            displayed_metric(Some(f64::NAN), Some(2.5), false),
            Some(2.5)
        );
        assert_eq!(displayed_rate(None, Some(100.0), true), None);
        assert_eq!(displayed_rate(Some(0.0), Some(100.0), true), Some(0.0));
    }

    #[tokio::test]
    async fn old_daemon_gets_one_strict_request_and_never_receives_legacy_fallback() {
        use std::num::NonZeroU16;
        use std::path::Path;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = ManagementClient::from_credentials(
            addr.ip(),
            Path::new(""),
            NonZeroU16::new(addr.port()),
            Some("test-token"),
        )
        .unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            // Read the request line only. An unrecognized route in the old
            // daemon returns 404 without starting a measurement.
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n") {
                assert!(request.len() < 512);
                request.push(socket.read_u8().await.unwrap());
            }
            assert_eq!(request, b"POST /peer/0000000001/measurement HTTP/1.1\r\n");
            socket
                .write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
            assert!(
                tokio::time::timeout(Duration::from_millis(250), listener.accept())
                    .await
                    .is_err()
            );
        });
        let error = client
            .peer_measurement_with_progress(
                "0000000001",
                &PeerSpeedTestRequest::default(),
                PeerMeasurementMode::Both,
                |_| panic!("unexpected progress"),
            )
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .starts_with("the local service does not support client-controlled measurement")
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn total_measurement_deadline_also_bounds_headers_and_plain_json_body() {
        use std::num::NonZeroU16;
        use std::path::Path;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        for headers in [false, true] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let client = ManagementClient::from_credentials(
                addr.ip(),
                Path::new(""),
                NonZeroU16::new(addr.port()),
                Some("test-token"),
            )
            .unwrap();
            let server = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    assert!(request.len() < 4096);
                    request.push(socket.read_u8().await.unwrap());
                }
                if headers {
                    socket
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 256\r\n\r\n{")
                        .await
                        .unwrap();
                }
                std::future::pending::<()>().await;
            });
            let result = tokio::time::timeout(
                Duration::from_secs(2),
                client.speed_test_stream_with_budget::<PeerMeasurementReply>(
                    "/peer/0000000001/measurement",
                    &PeerSpeedTestRequest::default(),
                    |_| panic!("unexpected progress"),
                    None,
                    Duration::from_millis(100),
                ),
            )
            .await;
            server.abort();
            let error = result.expect("measurement budget never fired").unwrap_err();
            assert_eq!(
                error.downcast_ref::<std::io::Error>().unwrap().kind(),
                std::io::ErrorKind::TimedOut,
            );
        }
    }

    #[test]
    fn parses_split_live_frames_and_authoritative_result() {
        let mut stream = ProgressFrames::<PeerSpeedTestReply>::default();
        let mut observed = Vec::new();
        let bytes = br#"{"event":"progress","sample":{"phase":"upload","elapsedMs":250.0,"bitsPerSecond":700.0,"rttMs":40.0}}
{"event":"result","reply":{"outcome":"busy"}}
"#;
        for chunk in bytes.chunks(13) {
            stream.feed(chunk, |sample| observed.push(sample)).unwrap();
        }
        assert_eq!(observed.len(), 1);
        assert_eq!(observed[0].phase, PeerSpeedTestPhase::Upload);
        assert_eq!(observed[0].bits_per_second, Some(700.));
        assert_eq!(stream.finish().unwrap(), PeerSpeedTestReply::Busy);
    }

    #[test]
    fn only_incomplete_phases_can_retain_confirmed_directions() {
        use PeerMeasurementReply::*;
        assert!(TimedOut.allows_partial());
        assert!(MeasurementUnconfirmed.allows_partial());
        for result in [
            SharedNetworkRequired,
            Unauthorized,
            Busy,
            Unavailable,
            Cancelled,
            InvalidOptions,
        ] {
            assert!(!result.allows_partial());
        }
    }

    #[test]
    fn timeout_retains_confirmed_transfer_without_reclassifying_the_run() {
        let data = br#"{"event":"result","reply":{"outcome":"timed-out"},"confirmed":{"peerId":"0000000001","networkId":"0000000000000001","rttMs":10.0,"download":{"bytesReceived":2048,"bytesSent":2560,"durationMs":2000.0,"bitsPerSecond":8192.0}}}
"#;
        let mut frames = ProgressFrames::<PeerMeasurementReply>::default();
        frames
            .feed(data, |_| panic!("unexpected progress"))
            .unwrap();
        let MeasurementResult {
            reply: outcome,
            confirmed: partial,
            diagnostics,
        } = frames.finish_with_partial().unwrap();
        assert!(diagnostics.is_none());
        assert_eq!(outcome, PeerMeasurementReply::TimedOut);
        let partial = partial.unwrap();
        assert_eq!(partial.download.unwrap().bytes_received, 2048);
        assert!(partial.upload.is_none());
        let old: MeasurementEvent<PeerMeasurementReply> = serde_json::from_slice(data).unwrap();
        assert!(matches!(
            old,
            MeasurementEvent::Result {
                reply: PeerMeasurementReply::TimedOut
            }
        ));
    }

    #[test]
    fn ping_result_does_not_manufacture_transfer_or_jitter_fields() {
        let mut frames = ProgressFrames::<PeerMeasurementReply>::default();
        let event = br#"{"event":"result","reply":{"outcome":"complete","report":{"peerId":"0000000001","networkId":"0000000000000001","rttMs":4.25}}}
"#;
        for chunk in event.chunks(7) {
            frames
                .feed(chunk, |_| panic!("unexpected progress"))
                .unwrap();
        }
        let PeerMeasurementReply::Complete { report } = frames.finish().unwrap() else {
            panic!("ping should complete");
        };
        assert_eq!(report.rtt_ms, 4.25);
        assert!(report.jitter_ms.is_none());
        assert!(report.upload.is_none() && report.download.is_none());
        let value = serde_json::to_value(report).unwrap();
        for missing in ["jitterMs", "upload", "download"] {
            assert!(value.get(missing).is_none());
        }
    }

    #[tokio::test]
    async fn a_terminal_frame_returns_before_the_body_ends() {
        struct NeverEnds(Option<Bytes>);
        impl hyper::body::Body for NeverEnds {
            type Data = Bytes;
            type Error = std::convert::Infallible;
            fn poll_frame(
                mut self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>>
            {
                match self.0.take() {
                    Some(bytes) => {
                        std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(bytes))))
                    }
                    None => std::task::Poll::Pending,
                }
            }
        }

        let body = NeverEnds(Some(Bytes::from_static(
            b"{\"event\":\"result\",\"reply\":{\"outcome\":\"busy\"}}\n",
        )));
        let reply = tokio::time::timeout(
            Duration::from_millis(20),
            read_progress::<_, PeerSpeedTestReply>(body, |_| {}),
        )
        .await
        .expect("terminal reply must not wait for EOF")
        .unwrap();
        assert_eq!(reply, MeasurementResult::new(PeerSpeedTestReply::Busy));
    }

    #[test]
    fn rejects_incomplete_oversized_or_repeated_terminal_frames() {
        assert!(
            ProgressFrames::<PeerSpeedTestReply>::default()
                .finish()
                .is_err()
        );
        assert!(
            ProgressFrames::<PeerSpeedTestReply>::default()
                .feed(&vec![b'x'; MAX_FRAME_BYTES + 1], |_| {})
                .is_err()
        );
        let mut stream = ProgressFrames::<PeerSpeedTestReply>::default();
        assert!(stream.feed(
            b"{\"event\":\"result\",\"reply\":{\"outcome\":\"busy\"}}\n{\"event\":\"result\",\"reply\":{\"outcome\":\"busy\"}}\n",
            |_| {},
        ).is_err());
        let mut stream = ProgressFrames::<PeerSpeedTestReply>::default();
        stream.feed(b"{\"", |_| {}).unwrap();
        assert!(stream.finish().is_err());
    }
}
