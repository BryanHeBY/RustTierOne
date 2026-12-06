//! Typed management requests and results for authenticated Moon endpoint diagnostics.

use std::{error::Error, net::SocketAddr};

use hyper::{Method, body::Bytes};
use serde::{Deserialize, Serialize};

use crate::ManagementClient;

/// Limit a probe to a physical transport.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum MoonProbeTransport {
    /// A direct ZeroTier datagram.
    Udp,
    /// A direct RustTier Moon stream.
    Tcp,
}

/// Optional filters for endpoints advertised by a particular Moon.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MoonProbeRequest {
    /// One ten-digit root node ID.
    pub root: Option<String>,
    /// An exact configured endpoint URL.
    pub endpoint: Option<String>,
    /// One of the supported transports.
    pub transport: Option<MoonProbeTransport>,
}

/// Outcome at the physical address reported by one diagnostic attempt.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum MoonProbeOutcome {
    /// A matched, authenticated reply arrived on the tested endpoint.
    Verified,
    /// The TCP handshake succeeded but the expected Moon did not authenticate.
    Unverified,
    /// The destination refused the TCP connection.
    Refused,
    /// The probe did not receive a reply before its deadline.
    TimedOut,
    /// DNS failed or produced no usable addresses.
    DnsFailed,
    /// Local policy or transport state prevented an attempt.
    Unavailable,
}

impl std::fmt::Display for MoonProbeOutcome {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(match self {
            Self::Verified => "verified",
            Self::Unverified => "unverified",
            Self::Refused => "refused",
            Self::TimedOut => "timed-out",
            Self::DnsFailed => "dns-failed",
            Self::Unavailable => "unavailable",
        })
    }
}

/// A result for one configured endpoint and one resolved IP address, if available.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MoonProbeResult {
    /// The expected root node ID.
    pub root: String,
    /// The full configured UDP or TCP URL.
    pub endpoint: String,
    /// The physical peer address used by this attempt.
    pub address: Option<SocketAddr>,
    /// Whether the TCP handshake succeeded.
    pub tcp_connected: bool,
    /// The best evidence obtained by this attempt.
    pub outcome: MoonProbeOutcome,
    /// HELLO round-trip milliseconds when authenticated.
    pub elapsed_ms: Option<u64>,
    /// Optional transport or local policy error.
    pub detail: Option<String>,
}

impl ManagementClient {
    /// Probe the already configured endpoints of a trusted Moon.
    pub async fn probe_moon(
        &self,
        world: &str,
        selection: &MoonProbeRequest,
    ) -> Result<Vec<MoonProbeResult>, Box<dyn Error>> {
        if !matches!(world.len(), 10 | 16) || !world.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("invalid Moon world ID".into());
        }
        let body = Bytes::from(serde_json::to_vec(selection)?);
        let request = self.request(Method::POST, &format!("/moon/{world}/probe"), Some(body))?;
        let result = self.request_success(request).await?;
        Ok(serde_json::from_slice(&result)?)
    }
}
