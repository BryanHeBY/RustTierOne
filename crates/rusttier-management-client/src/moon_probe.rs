//! Query Moon endpoint diagnostics and configure local endpoint selection.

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

/// A local preference for one of a Moon root's configured physical endpoints.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MoonPreference {
    /// Ten-digit root node ID.
    pub root: String,
    /// Full UDP or TCP endpoint URL, including its port.
    pub endpoint: String,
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

/// An existing probe observation, never a selection of the data path.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MoonPathObservation {
    /// Diagnostic outcome recorded by the daemon.
    pub result: MoonProbeResult,
    /// Age when the daemon produced this response, measured monotonically.
    pub age_ms: u64,
}

/// Core's current default path to a Moon root, independent of diagnostics
/// and of which configured endpoint URL resolves to this address.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MoonRootDefaultPath {
    /// Ten-digit root node ID.
    pub root: String,
    /// The concrete underlay destination known to the core.
    pub address: SocketAddr,
    /// Transport of the active physical socket; relay paths are excluded.
    pub transport: MoonProbeTransport,
}

/// Current preference plus recent explicit observations for one signed definition.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MoonPathSnapshot {
    /// Signed Moon definition timestamp in Unix milliseconds.
    pub timestamp: u64,
    /// Signed definition signature as lowercase hex, matching the Moon record.
    pub signature: String,
    /// Current local preference, not proof that this route is currently in use.
    pub preferred: Option<MoonPreference>,
    /// Recent results, sorted by root, endpoint and concrete address.
    pub observed: Vec<MoonPathObservation>,
    /// Nonexpired default paths reported by the core, not probe verdicts or URL choices.
    #[serde(default)]
    pub core_default_paths: Vec<MoonRootDefaultPath>,
}

impl ManagementClient {
    /// Read recent observations without running a probe or changing a preference.
    pub async fn moon_path_snapshot(
        &self,
        world: &str,
    ) -> Result<MoonPathSnapshot, Box<dyn Error>> {
        if !matches!(world.len(), 10 | 16) || !world.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("invalid Moon world ID".into());
        }
        let request = self.request(Method::GET, &format!("/moon/{world}/path-snapshot"), None)?;
        let result = self.request_success(request).await?;
        Ok(serde_json::from_slice(&result)?)
    }

    /// Read the configured Moon endpoint preference. `None` selects automatically.
    pub async fn moon_preference(
        &self,
        world: &str,
    ) -> Result<Option<MoonPreference>, Box<dyn Error>> {
        self.request_moon_preference(world, Method::GET, None).await
    }

    /// Prefer a configured endpoint, or restore automatic selection with `None`.
    pub async fn set_moon_preference(
        &self,
        world: &str,
        preference: Option<&MoonPreference>,
    ) -> Result<Option<MoonPreference>, Box<dyn Error>> {
        let (method, body) = match preference {
            Some(preference) => (
                Method::PUT,
                Some(Bytes::from(serde_json::to_vec(preference)?)),
            ),
            None => (Method::DELETE, None),
        };
        self.request_moon_preference(world, method, body).await
    }

    async fn request_moon_preference(
        &self,
        world: &str,
        method: Method,
        body: Option<Bytes>,
    ) -> Result<Option<MoonPreference>, Box<dyn Error>> {
        if !matches!(world.len(), 10 | 16) || !world.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("invalid Moon world ID".into());
        }
        let request = self.request(method, &format!("/moon/{world}/preference"), body)?;
        let result = self.request_success(request).await?;
        Ok(serde_json::from_slice(&result)?)
    }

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
