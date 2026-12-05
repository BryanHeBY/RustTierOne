//! Share the active overlay connectivity request and result with both clients.

use std::error::Error;
use std::fmt;
use std::net::IpAddr;
use std::num::NonZeroU16;

use hyper::{Method, body::Bytes};
use serde::{Deserialize, Serialize};

use crate::ManagementClient;

/// Ping a single overlay IP or connect to one TCP port.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
pub struct ProbeTarget {
    /// The destination IP within the selected overlay.
    pub address: IpAddr,
    /// The TCP destination port. When absent, use an ICMP echo.
    pub port: Option<NonZeroU16>,
}

/// The result of one attempt on the selected interface.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeResult {
    /// Target selected by the caller.
    pub target: ProbeTarget,
    /// Overlay device used by the socket.
    pub interface: Option<String>,
    /// Local source address selected for the probe.
    pub source: Option<IpAddr>,
    /// Result of the TCP or ICMP exchange.
    pub outcome: ProbeOutcome,
    /// Round-trip time or time to accept a TCP connection.
    pub elapsed_ms: Option<f64>,
    /// Platform error or explanation for a probe that could not run.
    pub detail: Option<String>,
}

/// Possible outcomes from an explicitly requested connectivity check.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProbeOutcome {
    /// A reply was received or the TCP connection was accepted.
    Reachable,
    /// The remote TCP port returned a connection refusal.
    Refused,
    /// The probe expired without a reply.
    TimedOut,
    /// An authorized overlay interface or an appropriate route was unavailable.
    Unavailable,
}

impl fmt::Display for ProbeOutcome {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str(match self {
            Self::Reachable => "reachable",
            Self::Refused => "refused",
            Self::TimedOut => "timed-out",
            Self::Unavailable => "unavailable",
        })
    }
}

impl ManagementClient {
    /// Run a connectivity check through one authorized local overlay interface.
    pub async fn probe_network(
        &self,
        network: &str,
        target: ProbeTarget,
    ) -> Result<ProbeResult, Box<dyn Error>> {
        if network.len() != 16 || !network.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("invalid network ID".into());
        }
        let body = Bytes::from(serde_json::to_vec(&target)?);
        let request = self.request(
            Method::POST,
            &format!("/network/{network}/probe"),
            Some(body),
        )?;
        let result = self.request_success(request).await?;
        Ok(serde_json::from_slice(&result)?)
    }
}
