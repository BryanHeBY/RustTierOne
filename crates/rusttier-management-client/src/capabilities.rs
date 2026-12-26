//! Discover optional features compiled into the connected daemon.

use std::error::Error;

use hyper::{Method, StatusCode};
use serde::{Deserialize, Serialize};

use crate::{ManagementClient, success_body};

/// Build-time support reported by the daemon. Runtime prerequisites may still be unavailable.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Capabilities {
    /// Inspect a binary Moon definition before requesting installation.
    pub moon_file_inspection: bool,
    /// Extended Moon endpoint configuration and connectivity probes.
    pub moon_endpoints: bool,
    /// Reported peer names and local aliases.
    pub peer_display_names: bool,
    /// Controller-certified network IPs in peer snapshots.
    pub peer_network_ips: bool,
    /// ICMP and TCP diagnostics through a selected virtual network.
    pub network_probe: bool,
    /// Bounded bidirectional speed tests on an authorized peer path.
    pub peer_speed_test: bool,
    /// Controller-provided split DNS on Linux.
    pub linux_split_dns: bool,
    /// Per-app UID policy routing managed by the daemon on Linux or Android.
    pub per_app_routing: bool,
    /// Optional TCP/UDP port forwarding bound only on active RustTier virtual interfaces.
    pub port_forwarding: bool,
}

impl ManagementClient {
    /// Read the optional features of this daemon.
    ///
    /// An older daemon without the discovery route returns `None`.
    pub async fn capabilities(&self) -> Result<Option<Capabilities>, Box<dyn Error>> {
        let response = self
            .send(self.request(Method::GET, "/capabilities", None)?)
            .await?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        Ok(Some(serde_json::from_slice(
            &success_body(response).await?,
        )?))
    }
}
