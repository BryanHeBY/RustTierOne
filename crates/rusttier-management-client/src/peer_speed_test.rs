//! Send bounded peer path measurements through the local management API.

use std::error::Error;
use std::net::SocketAddr;
use std::time::Duration;

use http_body_util::BodyExt;
use hyper::header::{ACCEPT, CONTENT_TYPE, HeaderValue};
use hyper::{Method, StatusCode, body::Bytes};
use serde::{Deserialize, Serialize};

use crate::ManagementClient;

/// A peer speed test and optional limits overriding the service defaults.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct PeerSpeedTestRequest {
    /// ID of the authorized network shared with this peer.
    pub network_id: Option<String>,
    /// Desired transfer duration in milliseconds for each direction.
    pub duration_ms: Option<u32>,
    /// Maximum transfer rate per direction, in bytes per second.
    pub max_bytes_per_second: Option<u32>,
    /// Maximum bytes transferred in one direction.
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

/// One direction's bounded transfer and delivered throughput.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerSpeedTestTransfer {
    /// Application payload bytes received at the destination.
    pub bytes_received: u64,
    /// Application payload bytes sent by the origin.
    pub bytes_sent: u64,
    /// Time from the sender's pacing window start to its last submitted payload, in milliseconds.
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
pub enum PeerSpeedTestEvent {
    /// A nonterminal progress observation.
    Progress {
        /// Measured values and active phase.
        sample: PeerSpeedTestProgress,
    },
    /// The existing bounded API response, exactly once.
    Result {
        /// The authoritative final result.
        reply: PeerSpeedTestReply,
    },
    /// The status a JSON caller would have received.
    Error {
        /// HTTP error status associated with the aborted measurement.
        status: u16,
    },
}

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
        self.speed_test_stream(&format!("/peer/{peer}/speed-test"), options, on_progress)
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
        self.speed_test_stream(&format!("/moon/{moon}/speed-test"), request, on_progress)
            .await
    }

    async fn speed_test_stream(
        &self,
        path: &str,
        options: &impl Serialize,
        mut on_progress: impl FnMut(PeerSpeedTestProgress),
    ) -> Result<PeerSpeedTestReply, Box<dyn Error>> {
        let data = Bytes::from(serde_json::to_vec(options)?);
        let mut request = self.request(Method::POST, path, Some(data))?;
        request.headers_mut().insert(
            ACCEPT,
            HeaderValue::from_static(SPEED_TEST_STREAM_CONTENT_TYPE),
        );
        let response = self.send(request).await?;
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

        tokio::time::timeout(
            Duration::from_secs(60),
            read_progress(response.into_body(), &mut on_progress),
        )
        .await
        .map_err(|_| "speed test stream did not return a final result in time")?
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

async fn read_progress<B>(
    mut body: B,
    mut on_progress: impl FnMut(PeerSpeedTestProgress),
) -> Result<PeerSpeedTestReply, Box<dyn Error>>
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
    B::Error: Error + 'static,
{
    let mut stream = ProgressFrames::default();
    while let Some(frame) = body.frame().await {
        if let Ok(chunk) = frame?.into_data() {
            stream.feed(&chunk, &mut on_progress)?;
            if stream.reply.is_some() {
                return stream.finish();
            }
        }
    }
    stream.finish()
}

// Both ends are deliberately bounded even when a daemon sends pathological frames.
const MAX_STREAM_BYTES: usize = 128 * 1024;
const MAX_FRAME_BYTES: usize = 8 * 1024;

#[derive(Default)]
struct ProgressFrames {
    current: Vec<u8>,
    total: usize,
    reply: Option<PeerSpeedTestReply>,
}

impl ProgressFrames {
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
            if self.reply.is_some() {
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
                PeerSpeedTestEvent::Progress { sample } => on_progress(sample),
                PeerSpeedTestEvent::Result { reply } => self.reply = Some(reply),
                PeerSpeedTestEvent::Error { status } => {
                    let status = StatusCode::from_u16(status)?;
                    return Err(format!("daemon returned HTTP {status}").into());
                }
            }
        }
        Ok(())
    }

    fn finish(self) -> Result<PeerSpeedTestReply, Box<dyn Error>> {
        if !self.current.is_empty() {
            return Err("incomplete speed test frame".into());
        }
        self.reply
            .ok_or_else(|| "speed test ended without a final result".into())
    }
}

#[cfg(test)]
mod progress_tests {
    use super::*;

    #[test]
    fn parses_split_live_frames_and_authoritative_result() {
        let mut stream = ProgressFrames::default();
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
        let reply = tokio::time::timeout(Duration::from_millis(20), read_progress(body, |_| {}))
            .await
            .expect("terminal reply must not wait for EOF")
            .unwrap();
        assert_eq!(reply, PeerSpeedTestReply::Busy);
    }

    #[test]
    fn rejects_incomplete_oversized_or_repeated_terminal_frames() {
        assert!(ProgressFrames::default().finish().is_err());
        assert!(
            ProgressFrames::default()
                .feed(&vec![b'x'; MAX_FRAME_BYTES + 1], |_| {})
                .is_err()
        );
        let mut stream = ProgressFrames::default();
        assert!(stream.feed(
            b"{\"event\":\"result\",\"reply\":{\"outcome\":\"busy\"}}\n{\"event\":\"result\",\"reply\":{\"outcome\":\"busy\"}}\n",
            |_| {},
        ).is_err());
        let mut stream = ProgressFrames::default();
        stream.feed(b"{\"", |_| {}).unwrap();
        assert!(stream.finish().is_err());
    }
}
