use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use ipnet::IpNet;
use rusttier::{BondPolicy, NodeOptions};
use serde::Deserialize;

use crate::wire::{PeerPaths, PortOptions, RelaySettings, UnderlayPolicy};

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct LocalConfig {
    pub settings: Settings,
    physical: BTreeMap<String, PhysicalPath>,
    #[serde(rename = "virtual")]
    peers: BTreeMap<String, VirtualPeer>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct PhysicalPath {
    blacklist: bool,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct VirtualPeer {
    blacklist: Vec<String>,
    #[serde(rename = "try")]
    hints: Vec<String>,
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
    bind: Option<Vec<IpAddr>>,
    interface_prefix_blacklist: Vec<String>,
    default_bonding_policy: Option<String>,
}

impl LocalConfig {
    pub fn load(home: &Path) -> io::Result<Self> {
        let data = match fs::read(home.join("local.conf")) {
            Ok(data) => data,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(error) => return Err(error),
        };
        serde_json::from_slice(&data)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }

    pub fn underlay(&self, cli_bind: Option<IpAddr>) -> io::Result<UnderlayPolicy> {
        let global = self
            .physical
            .iter()
            .filter(|(_, path)| path.blacklist)
            .map(|(prefix, _)| parse_prefix(prefix))
            .collect::<io::Result<_>>()?;
        let mut peers = BTreeMap::new();
        for (id, peer) in &self.peers {
            let node = u64::from_str_radix(id, 16)
                .ok()
                .filter(|&node| {
                    node != 0 && id.len() == 10 && id.bytes().all(|digit| digit.is_ascii_hexdigit())
                })
                .ok_or_else(|| invalid(format!("invalid virtual node ID {id}")))?;
            let blocked = peer
                .blacklist
                .iter()
                .map(|prefix| parse_prefix(prefix))
                .collect::<io::Result<_>>()?;
            let hints = peer
                .hints
                .iter()
                .map(|hint| {
                    parse_endpoint(hint)
                        .ok_or_else(|| invalid(format!("invalid path hint {hint} for {id}")))
                })
                .collect::<io::Result<_>>()?;
            peers.insert(node, PeerPaths::new(blocked, hints));
        }
        let bind = match cli_bind {
            Some(address) if address.is_unspecified() => Vec::new(),
            Some(address) => vec![address],
            None => self.settings.bind.clone().unwrap_or_default(),
        };
        Ok(UnderlayPolicy::new(
            bind,
            self.settings.interface_prefix_blacklist.clone(),
            global,
            peers,
        ))
    }
}

impl Settings {
    pub fn bonding_policy(&self) -> io::Result<BondPolicy> {
        let policy = self.default_bonding_policy.as_deref().unwrap_or("none");
        if policy.is_empty() {
            return Ok(BondPolicy::None);
        }
        policy
            .parse()
            .map_err(|error| invalid(format!("{error}: {policy}")))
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
            relay.address = parse_endpoint(address)
                .ok_or_else(|| invalid("invalid local.conf tcpFallbackRelay"))?;
        }
        Ok(relay)
    }
}
fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn parse_endpoint(value: &str) -> Option<SocketAddr> {
    let address = match value.split_once('/') {
        Some((ip, port)) => SocketAddr::new(ip.parse().ok()?, port.parse().ok()?),
        None => value.parse().ok()?,
    };
    (address.port() != 0 && !address.ip().is_unspecified() && !address.ip().is_multicast())
        .then_some(address)
}

fn parse_prefix(value: &str) -> io::Result<IpNet> {
    value
        .parse::<IpNet>()
        .or_else(|_| value.parse::<IpAddr>().map(IpNet::from))
        .map_err(|_| invalid(format!("invalid physical prefix {value}")))
}
