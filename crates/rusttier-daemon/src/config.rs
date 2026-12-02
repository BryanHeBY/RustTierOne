use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use ipnet::IpNet;
use rusttier::{
    BondConfig, BondLink, BondLinkQuality, BondLinkSelection, BondPolicy, BondProfile, NodeOptions,
};
use serde::Deserialize;
use serde_json::{Map, Value};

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
    pub enable_metrics: bool,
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
    policies: BTreeMap<String, BondProfileConfig>,
    peer_specific_bonds: BTreeMap<String, String>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct BondProfileConfig {
    base_policy: String,
    failover_interval: Option<u32>,
    up_delay: u16,
    down_delay: u16,
    packets_per_link: Option<u16>,
    link_select_method: Option<String>,
    active_reselect: Option<String>,
    link_quality: Option<LinkQuality>,
    links: BTreeMap<String, LinkConfig>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct LinkConfig {
    failover_to: String,
    capacity: u32,
    mtu: u16,
    ipv_pref: u8,
    enabled: Option<ConfigBoolean>,
    mode: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ConfigBoolean {
    Bool(bool),
    Integer(u64),
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct LinkQuality {
    lat_max: Option<f32>,
    pdv_max: Option<f32>,
    plr_max: Option<f32>,
    per_max: Option<f32>,
    lat_weight: Option<f32>,
    pdv_weight: Option<f32>,
    plr_weight: Option<f32>,
    per_weight: Option<f32>,
}

impl LocalConfig {
    pub fn load(home: &Path) -> io::Result<(Self, Map<String, Value>)> {
        let data = match fs::read(home.join("local.conf")) {
            Ok(data) => data,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok((Self::default(), Map::new()));
            }
            Err(error) => return Err(error),
        };
        let source: Map<String, Value> = serde_json::from_slice(&data)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let parsed = serde_json::from_slice(&data)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        Ok((parsed, source))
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
            let node =
                node_id(id).ok_or_else(|| invalid(format!("invalid virtual node ID {id}")))?;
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
    pub fn bonding(&self) -> io::Result<BondConfig> {
        let mut config = BondConfig {
            default_policy: self.default_bonding_policy.clone().unwrap_or_default(),
            ..BondConfig::default()
        };
        for (name, profile) in &self.policies {
            if name.is_empty() || name.parse::<BondPolicy>().is_ok() {
                return Err(invalid(format!(
                    "invalid custom bonding policy name {name:?}"
                )));
            }
            let profile = profile
                .to_profile()
                .map_err(|error| invalid(format!("invalid bonding policy {name:?}: {error}")))?;
            config.profiles.insert(name.clone(), profile);
        }
        let known =
            |name: &str| name.parse::<BondPolicy>().is_ok() || config.profiles.contains_key(name);
        if !config.default_policy.is_empty() && !known(&config.default_policy) {
            return Err(invalid(format!(
                "unknown default bonding policy {:?}",
                config.default_policy
            )));
        }
        for (id, policy) in &self.peer_specific_bonds {
            let peer =
                node_id(id).ok_or_else(|| invalid(format!("invalid bonding peer ID {id}")))?;
            if !known(policy) {
                return Err(invalid(format!(
                    "unknown bonding policy {policy:?} for peer {id}"
                )));
            }
            if config.peers.insert(peer, policy.clone()).is_some() {
                return Err(invalid(format!("duplicate bonding peer ID {id}")));
            }
        }
        Ok(config)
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

impl BondProfileConfig {
    fn to_profile(&self) -> io::Result<BondProfile> {
        let base_policy = self
            .base_policy
            .parse::<BondPolicy>()
            .ok()
            .filter(|&policy| policy != BondPolicy::None)
            .ok_or_else(|| invalid(format!("unknown base policy {:?}", self.base_policy)))?;
        let link_select_method = match self
            .link_select_method
            .as_deref()
            .or(self.active_reselect.as_deref())
        {
            None | Some("always") => BondLinkSelection::Always,
            Some("better") => BondLinkSelection::Better,
            Some("failure") => BondLinkSelection::Failure,
            Some("optimize") => BondLinkSelection::Optimize,
            Some(value) => return Err(invalid(format!("unknown link selection method {value:?}"))),
        };
        let links = self
            .links
            .iter()
            .map(|(name, link)| Ok((name.clone(), link.to_link()?)))
            .collect::<io::Result<_>>()?;
        Ok(BondProfile {
            base_policy,
            failover_interval_ms: self.failover_interval,
            up_delay_ms: self.up_delay,
            down_delay_ms: self.down_delay,
            packets_per_link: self.packets_per_link,
            link_select_method,
            quality: self.link_quality.as_ref().map(LinkQuality::to_quality),
            links,
        })
    }
}

impl LinkConfig {
    fn to_link(&self) -> io::Result<BondLink> {
        let spare = match self.mode.as_deref() {
            None | Some("spare") => true,
            Some("primary") => false,
            Some(value) => return Err(invalid(format!("unknown link mode {value:?}"))),
        };
        let enabled = match self.enabled {
            None => true,
            Some(ConfigBoolean::Bool(flag)) => flag,
            Some(ConfigBoolean::Integer(value)) => value != 0,
        };
        Ok(BondLink {
            failover_to: self.failover_to.clone(),
            capacity: self.capacity,
            mtu: self.mtu,
            ip_preference: self.ipv_pref,
            enabled,
            spare,
        })
    }
}

impl LinkQuality {
    fn to_quality(&self) -> BondLinkQuality {
        let defaults = BondLinkQuality::default();
        let limits = [self.lat_max, self.pdv_max, self.plr_max, self.per_max];
        let weights = [
            self.lat_weight,
            self.pdv_weight,
            self.plr_weight,
            self.per_weight,
        ];
        BondLinkQuality {
            limits: std::array::from_fn(|i| limits[i].unwrap_or(defaults.limits[i])),
            weights: if weights.iter().any(Option::is_some) {
                weights.map(Option::unwrap_or_default)
            } else {
                defaults.weights
            },
        }
    }
}

fn node_id(id: &str) -> Option<u64> {
    if id.len() != 10 || !id.bytes().all(|digit| digit.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(id, 16).ok().filter(|&node| node != 0)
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
