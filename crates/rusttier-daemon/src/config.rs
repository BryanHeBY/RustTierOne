use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::str::FromStr;

use ipnet::IpNet;
use rusttier::{
    AddressPrefix, BondConfig, BondLink, BondLinkQuality, BondLinkSelection, BondPolicy,
    BondProfile, MAX_PHYSICAL_PATHS, NodeOptions, PhysicalPathConfig,
};
use serde::{Deserialize, Deserializer, de};
use serde_json::{Map, Value};

use crate::wire::{PeerPaths, PortOptions, RelaySettings, TransportOptions, UnderlayPolicy};

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct LocalConfig {
    pub settings: Settings,
    physical: BTreeMap<String, PhysicalPath>,
    #[serde(rename = "virtual")]
    peers: BTreeMap<String, VirtualPeer>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct PhysicalPath {
    #[serde(deserialize_with = "deserialize_config_bool")]
    blacklist: bool,
    #[serde(deserialize_with = "deserialize_trusted_path_id")]
    trusted_path_id: u64,
    #[serde(deserialize_with = "deserialize_optional_number")]
    mtu: Option<i32>,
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
    #[serde(deserialize_with = "deserialize_optional_number")]
    pub primary_port: Option<u16>,
    #[serde(deserialize_with = "deserialize_config_bool")]
    pub enable_metrics: bool,
    #[serde(deserialize_with = "deserialize_config_bool")]
    pub enable_web_server: bool,
    pub vault: Option<crate::vault::Settings>,
    allow_management_from: Option<Vec<String>>,
    #[serde(deserialize_with = "deserialize_optional_config_bool")]
    allow_secondary_port: Option<bool>,
    #[serde(deserialize_with = "deserialize_number")]
    secondary_port: u16,
    #[serde(deserialize_with = "deserialize_optional_config_bool")]
    port_mapping_enabled: Option<bool>,
    #[serde(deserialize_with = "deserialize_number")]
    tertiary_port: u16,
    tcp_fallback_relay: Option<String>,
    #[serde(deserialize_with = "deserialize_optional_config_bool")]
    allow_tcp_fallback_relay: Option<bool>,
    #[serde(deserialize_with = "deserialize_optional_config_bool")]
    force_tcp_relay: Option<bool>,
    #[serde(deserialize_with = "deserialize_config_bool")]
    encrypted_hello_enabled: bool,
    #[serde(deserialize_with = "deserialize_config_bool")]
    low_bandwidth_mode: bool,
    #[serde(deserialize_with = "deserialize_config_bool")]
    multicore_enabled: bool,
    #[serde(deserialize_with = "deserialize_number")]
    concurrency: usize,
    #[serde(deserialize_with = "deserialize_config_bool")]
    cpu_pinning_enabled: bool,
    #[serde(deserialize_with = "deserialize_bind_addresses")]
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
    #[serde(deserialize_with = "deserialize_optional_number")]
    failover_interval: Option<u32>,
    #[serde(deserialize_with = "deserialize_number")]
    up_delay: u16,
    #[serde(deserialize_with = "deserialize_number")]
    down_delay: u16,
    #[serde(deserialize_with = "deserialize_optional_number")]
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
    #[serde(deserialize_with = "deserialize_number")]
    capacity: u32,
    #[serde(deserialize_with = "deserialize_number")]
    mtu: u16,
    #[serde(deserialize_with = "deserialize_number")]
    ipv_pref: u8,
    #[serde(deserialize_with = "deserialize_optional_number")]
    enabled: Option<u64>,
    mode: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ConfigNumber<T> {
    Number(T),
    Text(String),
    Boolean(bool),
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct LinkQuality {
    #[serde(deserialize_with = "deserialize_optional_number")]
    lat_max: Option<f32>,
    #[serde(deserialize_with = "deserialize_optional_number")]
    pdv_max: Option<f32>,
    #[serde(deserialize_with = "deserialize_optional_number")]
    plr_max: Option<f32>,
    #[serde(deserialize_with = "deserialize_optional_number")]
    per_max: Option<f32>,
    #[serde(deserialize_with = "deserialize_optional_number")]
    lat_weight: Option<f32>,
    #[serde(deserialize_with = "deserialize_optional_number")]
    pdv_weight: Option<f32>,
    #[serde(deserialize_with = "deserialize_optional_number")]
    plr_weight: Option<f32>,
    #[serde(deserialize_with = "deserialize_optional_number")]
    per_weight: Option<f32>,
}

fn deserialize_number<'de, D, T>(input: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + FromStr + From<u8> + Default,
{
    Ok(deserialize_optional_number(input)?.unwrap_or_default())
}

fn deserialize_optional_number<'de, D, T>(input: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + FromStr + From<u8>,
{
    Option::<ConfigNumber<T>>::deserialize(input)?
        .map(|value| match value {
            ConfigNumber::Number(number) => Ok(number),
            ConfigNumber::Text(text) => text
                .trim()
                .parse()
                .map_err(|_| de::Error::custom("expected a decimal value in the supported range")),
            ConfigNumber::Boolean(flag) => Ok(T::from(u8::from(flag))),
        })
        .transpose()
}

fn deserialize_config_bool<'de, D: Deserializer<'de>>(input: D) -> Result<bool, D::Error> {
    Ok(deserialize_optional_config_bool(input)?.unwrap_or_default())
}

fn deserialize_bind_addresses<'de, D: Deserializer<'de>>(
    input: D,
) -> Result<Option<Vec<IpAddr>>, D::Error> {
    Option::<Vec<String>>::deserialize(input)?
        .map(|addresses| {
            addresses
                .iter()
                .map(|value| {
                    // ZeroTier's Binder replaces the suffix with the configured daemon ports.
                    let host = match value.split_once('/') {
                        Some((host, port)) if port.parse::<u16>().is_ok() => host,
                        _ => value,
                    };
                    host.parse()
                        .map_err(|_| de::Error::custom(format!("invalid bind address {value:?}")))
                })
                .collect()
        })
        .transpose()
}

fn deserialize_optional_config_bool<'de, D: Deserializer<'de>>(
    input: D,
) -> Result<Option<bool>, D::Error> {
    Option::<Value>::deserialize(input)?
        .map(|value| match value {
            Value::Bool(flag) => Ok(flag),
            Value::Number(number) => Ok(number.as_f64().is_some_and(|value| value.trunc() != 0.0)),
            Value::String(text) => Ok(text.starts_with(['t', 'T', '1'])),
            _ => Err(de::Error::custom(
                "expected a boolean, number, string, or null",
            )),
        })
        .transpose()
}

impl LocalConfig {
    pub fn from_source(source: Map<String, Value>) -> io::Result<Self> {
        serde_json::from_value(Value::Object(source))
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }

    pub fn load(
        home: &Path,
        previous: Option<&Map<String, Value>>,
    ) -> io::Result<(Self, Map<String, Value>)> {
        let data = match fs::read(home.join("local.conf")) {
            Ok(data) => data,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(error),
        };
        let source = if data.is_empty() {
            previous.cloned().unwrap_or_default()
        } else {
            serde_json::from_slice(&data)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?
        };
        let parsed = Self::from_source(source.clone())?;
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

    pub fn physical_paths(
        &self,
        home: &Path,
    ) -> io::Result<Vec<(AddressPrefix, PhysicalPathConfig)>> {
        let mut paths = legacy_trusted_paths(home)?;
        for (network, path) in &self.physical {
            if path.trusted_path_id == 0 && path.mtu.is_none() {
                continue;
            }
            let prefix = parse_prefix(network)?.trunc();
            let config = paths.entry(prefix).or_default();
            if path.trusted_path_id != 0 {
                config.trusted_path_id = path.trusted_path_id;
            }
            config.mtu = path.mtu.unwrap_or_default();
        }
        if paths.len() > MAX_PHYSICAL_PATHS {
            return Err(invalid(format!(
                "at most {MAX_PHYSICAL_PATHS} physical path entries are supported"
            )));
        }
        Ok(paths
            .into_iter()
            .map(|(prefix, config)| {
                (
                    AddressPrefix {
                        address: prefix.network(),
                        prefix_len: prefix.prefix_len(),
                    },
                    config,
                )
            })
            .collect())
    }
}

fn legacy_trusted_paths(home: &Path) -> io::Result<BTreeMap<IpNet, PhysicalPathConfig>> {
    let file = match fs::read_to_string(home.join("trustedpaths")) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(error),
    };
    Ok(file
        .lines()
        .filter_map(|line| {
            let mut fields = line
                .split(|character: char| character == '=' || character.is_ascii_whitespace())
                .filter(|field| !field.is_empty());
            let id = fields.next()?;
            let hexadecimal = id
                .strip_prefix("0x")
                .or_else(|| id.strip_prefix("0X"))
                .unwrap_or(id);
            let trusted_path_id = u64::from_str_radix(hexadecimal, 16).ok()?;
            let prefix: IpNet = fields.next()?.parse().ok()?;
            (trusted_path_id != 0 && prefix.prefix_len() > 0).then_some((
                prefix.trunc(),
                PhysicalPathConfig {
                    trusted_path_id,
                    mtu: 0,
                },
            ))
        })
        .collect())
}

fn deserialize_trusted_path_id<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<u64, D::Error> {
    match Value::deserialize(input)? {
        Value::Number(number) => number.as_u64(),
        Value::String(decimal) => decimal.parse().ok(),
        _ => None,
    }
    .ok_or_else(|| serde::de::Error::custom("trustedPathId must be an unsigned 64-bit integer"))
}

impl Settings {
    pub fn management_sources(&self) -> io::Result<Vec<IpNet>> {
        self.allow_management_from
            .iter()
            .flatten()
            .map(|prefix| {
                parse_prefix(prefix)
                    .map_err(|_| invalid(format!("invalid allowManagementFrom prefix {prefix:?}")))
            })
            .collect()
    }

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
        config
            .validate()
            .map_err(|error| invalid(error.to_string()))?;
        Ok(config)
    }

    fn ports(&self) -> PortOptions {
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

    pub fn tap(&self) -> crate::tap::WorkerOptions {
        crate::tap::WorkerOptions {
            enabled: self.multicore_enabled,
            concurrency: self.concurrency,
            pin_cpus: self.cpu_pinning_enabled,
        }
    }

    pub fn transport(&self) -> io::Result<TransportOptions> {
        let mut relay = RelaySettings::default();
        relay.allowed = self.allow_tcp_fallback_relay.unwrap_or(relay.allowed);
        relay.forced = self.force_tcp_relay.unwrap_or(relay.forced);
        if let Some(address) = &self.tcp_fallback_relay {
            relay.address = parse_endpoint(address)
                .ok_or_else(|| invalid("invalid local.conf tcpFallbackRelay"))?;
        }
        Ok(TransportOptions {
            ports: self.ports(),
            relay,
            bonding_enabled: false,
        })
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
        Ok(BondLink {
            failover_to: self.failover_to.clone(),
            capacity: self.capacity,
            mtu: self.mtu,
            ip_preference: self.ipv_pref,
            enabled: self.enabled.unwrap_or(1) != 0,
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

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn merges_legacy_trust_with_prefix_mtu_and_json_overrides() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("trustedpaths"),
            "b1=192.0.2.91/24\n0x100 fd61::22/64\n0=198.51.100.0/24\n",
        )
        .unwrap();
        let config: LocalConfig = serde_json::from_value(json!({"physical": {
            "192.0.2.0/24": {"mtu": 880},
            "fd61::/64": {"trustedPathId": "18446744073709551615", "mtu": 920},
            "203.0.113.0/24": {"blacklist": true}
        }}))
        .unwrap();
        let paths = config.physical_paths(dir.path()).unwrap();
        assert_eq!(paths.len(), 2);
        assert_eq!(
            paths[0],
            (
                AddressPrefix {
                    address: "192.0.2.0".parse().unwrap(),
                    prefix_len: 24
                },
                PhysicalPathConfig {
                    mtu: 880,
                    trusted_path_id: 0xb1
                }
            )
        );
        assert_eq!(
            paths[1],
            (
                AddressPrefix {
                    address: "fd61::".parse().unwrap(),
                    prefix_len: 64
                },
                PhysicalPathConfig {
                    mtu: 920,
                    trusted_path_id: u64::MAX
                }
            )
        );
    }
}
