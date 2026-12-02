use std::fs;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use rusttier::NodeOptions;
use serde::Deserialize;

use crate::wire::{PortOptions, RelaySettings};

#[derive(Deserialize)]
struct LocalConfig {
    #[serde(default)]
    settings: Settings,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Settings {
    pub primary_port: Option<u16>,
    allow_secondary_port: Option<bool>,
    secondary_port: u16,
    port_mapping_enabled: Option<bool>,
    tertiary_port: u16,
    tcp_fallback_relay: Option<String>,
    allow_tcp_fallback_relay: Option<bool>,
    force_tcp_relay: Option<bool>,
    encrypted_hello_enabled: bool,
    low_bandwidth_mode: bool,
}

impl Settings {
    pub fn load(home: &Path) -> io::Result<Self> {
        let data = match fs::read(home.join("local.conf")) {
            Ok(data) => data,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(error) => return Err(error),
        };
        serde_json::from_slice::<LocalConfig>(&data)
            .map(|config| config.settings)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }

    pub fn ports(&self) -> PortOptions {
        PortOptions {
            secondary: self
                .allow_secondary_port
                .unwrap_or(true)
                .then_some(self.secondary_port),
            mapped: self
                .port_mapping_enabled
                .unwrap_or(true)
                .then_some(self.tertiary_port),
        }
    }

    pub fn node(&self) -> NodeOptions {
        NodeOptions {
            encrypted_hello: self.encrypted_hello_enabled,
            low_bandwidth_mode: self.low_bandwidth_mode,
        }
    }

    pub fn relay(&self) -> io::Result<RelaySettings> {
        let mut relay = RelaySettings::default();
        relay.allowed = self.allow_tcp_fallback_relay.unwrap_or(relay.allowed);
        relay.forced = self.force_tcp_relay.unwrap_or(relay.forced);
        if let Some(address) = &self.tcp_fallback_relay {
            let parsed = if let Some((ip, port)) = address.split_once('/') {
                ip.parse::<IpAddr>()
                    .ok()
                    .zip(port.parse::<u16>().ok())
                    .map(SocketAddr::from)
            } else {
                address.parse::<SocketAddr>().ok()
            };
            relay.address = parsed
                .filter(|address| address.port() != 0)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid local.conf tcpFallbackRelay",
                    )
                })?;
        }
        Ok(relay)
    }
}
