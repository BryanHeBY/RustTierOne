//! Send bounded peer path measurements through the local management API.

use std::error::Error;
use std::net::SocketAddr;

use hyper::{Method, body::Bytes};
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
