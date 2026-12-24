//! Read local.conf and translate its compatible settings into validated daemon options.

use std::collections::BTreeMap;
#[cfg(test)]
use std::fs;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::str::FromStr;

use ipnet::IpNet;
use rusttier::{AddressPrefix, MAX_PHYSICAL_PATHS, NodeOptions, PhysicalPathConfig};
use serde::{Deserialize, Deserializer, de};
use serde_json::{Map, Value};

use crate::wire::{PeerPaths, PortOptions, RelaySettings, TransportOptions, UnderlayPolicy};

mod bonding;

use bonding::BondProfileConfig;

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
    #[cfg(feature = "peer-speed-test")]
    #[serde(deserialize_with = "deserialize_speed_test_responder")]
    peer_speed_test_responder: Option<bool>,
    #[cfg(feature = "peer-display-names")]
    display_name: Option<String>,
    #[cfg(feature = "peer-display-names")]
    peer_aliases: BTreeMap<String, String>,
    #[cfg(feature = "moon-endpoints")]
    pub moon_endpoints: BTreeMap<String, BTreeMap<String, Vec<String>>>,
    #[cfg(feature = "moon-endpoints")]
    pub moon_tcp_listen: Vec<SocketAddr>,
    #[serde(deserialize_with = "deserialize_optional_number")]
    pub primary_port: Option<u16>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[serde(deserialize_with = "deserialize_managed_route_protocol")]
    pub managed_route_protocol: crate::routes::ManagedProtocol,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[serde(deserialize_with = "deserialize_managed_route_table")]
    pub managed_route_table: crate::routes::ManagedTable,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[serde(deserialize_with = "deserialize_managed_route_rule_priority")]
    pub managed_route_rule_priority: Option<crate::routes::ManagedRulePriority>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    per_app_routing: Option<rusttier_management_client::per_app_routing::PerAppRoutingConfig>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    port_forwarding: Option<rusttier_management_client::port_forwarding::PortForwardConfig>,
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
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[serde(deserialize_with = "deserialize_config_bool")]
    multicore_enabled: bool,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[serde(deserialize_with = "deserialize_number")]
    concurrency: usize,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[serde(deserialize_with = "deserialize_config_bool")]
    cpu_pinning_enabled: bool,
    #[serde(deserialize_with = "deserialize_bind_addresses")]
    bind: Option<Vec<IpAddr>>,
    interface_prefix_blacklist: Vec<String>,
    default_bonding_policy: Option<String>,
    policies: BTreeMap<String, BondProfileConfig>,
    peer_specific_bonds: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ConfigNumber<T> {
    Number(T),
    Text(String),
    Boolean(bool),
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn deserialize_managed_route_protocol<'de, D>(
    input: D,
) -> Result<crate::routes::ManagedProtocol, D::Error>
where
    D: Deserializer<'de>,
{
    match deserialize_optional_number(input)? {
        Some(number) => crate::routes::ManagedProtocol::local(number)
            .ok_or_else(|| de::Error::custom("managedRouteProtocol must be between 200 and 252")),
        None => Ok(crate::routes::ManagedProtocol::default()),
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn deserialize_managed_route_table<'de, D>(
    input: D,
) -> Result<crate::routes::ManagedTable, D::Error>
where
    D: Deserializer<'de>,
{
    match deserialize_optional_number(input)? {
        Some(number) => crate::routes::ManagedTable::custom(number)
            .ok_or_else(|| de::Error::custom("managedRouteTable must be between 1 and 252")),
        None => Ok(crate::routes::ManagedTable::default()),
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn deserialize_managed_route_rule_priority<'de, D>(
    input: D,
) -> Result<Option<crate::routes::ManagedRulePriority>, D::Error>
where
    D: Deserializer<'de>,
{
    match deserialize_optional_number(input)? {
        Some(number) => crate::routes::ManagedRulePriority::new(number)
            .map(Some)
            .ok_or_else(|| {
                de::Error::custom("managedRouteRulePriority must be between 1 and 32765")
            }),
        None => Ok(None),
    }
}

#[cfg(feature = "peer-speed-test")]
fn deserialize_speed_test_responder<'de, D: Deserializer<'de>>(
    input: D,
) -> Result<Option<bool>, D::Error> {
    bool::deserialize(input).map(Some)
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

#[cfg(feature = "peer-speed-test")]
impl Settings {
    pub fn peer_speed_test_responder(&self) -> bool {
        self.peer_speed_test_responder.unwrap_or(true)
    }
}

impl LocalConfig {
    pub const MAX_FILE_BYTES: u64 = rusttier_cli::MAX_LOCAL_CONFIG_BYTES;

    pub fn from_source(source: Map<String, Value>) -> io::Result<Self> {
        serde_json::from_value(Value::Object(source))
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }

    pub fn load(
        home: &Path,
        previous: Option<&Map<String, Value>>,
    ) -> io::Result<(Self, Map<String, Value>)> {
        let data =
            match crate::credentials::read_config(&home.join("local.conf"), Self::MAX_FILE_BYTES) {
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

pub(crate) const fn mobile_underlay_enabled() -> bool {
    cfg!(any(target_os = "android", feature = "android-ksu"))
}

fn legacy_trusted_paths(home: &Path) -> io::Result<BTreeMap<IpNet, PhysicalPathConfig>> {
    let file = match crate::credentials::read_config(&home.join("trustedpaths"), 1024 * 1024) {
        Ok(file) => String::from_utf8(file)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?,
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
    #[cfg(feature = "peer-display-names")]
    pub fn peer_display_names(&self) -> io::Result<rusttier::PeerDisplayNameConfig> {
        let mut aliases = BTreeMap::new();
        for (id, name) in &self.peer_aliases {
            if id.len() != 10 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(invalid("invalid peerAliases node ID"));
            }
            let id =
                u64::from_str_radix(id, 16).map_err(|_| invalid("invalid peerAliases node ID"))?;
            if aliases.insert(id, name.clone()).is_some() {
                return Err(invalid("duplicate peerAliases node ID"));
            }
        }
        rusttier::PeerDisplayNameConfig::new(self.display_name.clone(), aliases)
    }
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

    fn ports(&self) -> PortOptions {
        PortOptions {
            secondary: self
                .allow_secondary_port
                .unwrap_or(true)
                .then_some(self.secondary_port),
            mapped: self
                .port_mapping_enabled
                .unwrap_or(!mobile_underlay_enabled())
                .then_some(self.tertiary_port),
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn per_app_routing(
        &self,
    ) -> io::Result<rusttier_management_client::per_app_routing::PerAppRoutingConfig> {
        self.per_app_routing
            .clone()
            .unwrap_or_default()
            .normalized()
            .map_err(invalid)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn port_forwarding(
        &self,
    ) -> io::Result<rusttier_management_client::port_forwarding::PortForwardConfig> {
        self.port_forwarding
            .clone()
            .unwrap_or_default()
            .normalized()
            .map_err(invalid)
    }

    pub fn node(&self) -> NodeOptions {
        NodeOptions {
            #[cfg(feature = "peer-speed-test")]
            peer_speed_test_responder: self.peer_speed_test_responder(),
            encrypted_hello: self.encrypted_hello_enabled,
            low_bandwidth_mode: self.low_bandwidth_mode,
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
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
    fn mtu_only_prefix_keeps_normal_path_authentication() {
        let home = tempfile::tempdir().unwrap();
        let config: LocalConfig =
            serde_json::from_value(json!({ "physical": { "192.0.2.0/24": { "mtu": 880 } } }))
                .unwrap();

        let paths = config.physical_paths(home.path()).unwrap();
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].1.mtu, 880);
        assert_eq!(paths[0].1.trusted_path_id, 0);
    }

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

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn validates_managed_route_table_and_rule_priority_settings() {
        let config: LocalConfig = serde_json::from_value(json!({
            "settings": {
                "managedRouteTable": 250,
                "managedRouteRulePriority": 9500
            }
        }))
        .unwrap();
        assert_eq!(config.settings.managed_route_table.raw(), 250);
        assert_eq!(
            config.settings.managed_route_rule_priority.unwrap().raw(),
            9500
        );

        assert!(
            serde_json::from_value::<LocalConfig>(json!({
                "settings": { "managedRouteTable": 254 }
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<LocalConfig>(json!({
                "settings": { "managedRouteRulePriority": 0 }
            }))
            .is_err()
        );
    }

    #[test]
    fn port_mapping_defaults_to_disabled_under_mobile_profile() {
        let default_cfg: LocalConfig = serde_json::from_value(json!({})).unwrap();
        assert_eq!(
            default_cfg.settings.ports().mapped.is_some(),
            !mobile_underlay_enabled()
        );

        let enabled: LocalConfig =
            serde_json::from_value(json!({ "settings": { "portMappingEnabled": true } })).unwrap();
        assert!(enabled.settings.ports().mapped.is_some());

        let disabled: LocalConfig =
            serde_json::from_value(json!({ "settings": { "portMappingEnabled": false } })).unwrap();
        assert!(disabled.settings.ports().mapped.is_none());
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn parses_and_validates_per_app_routing_settings() {
        let default_cfg: LocalConfig = serde_json::from_value(json!({})).unwrap();
        let default_policy = default_cfg.settings.per_app_routing().unwrap();
        assert_eq!(
            default_policy.mode,
            rusttier_management_client::per_app_routing::PerAppRoutingMode::All
        );
        assert!(!default_policy.include_root);
        assert!(default_policy.all_users);

        let cfg: LocalConfig = serde_json::from_value(json!({
            "settings": {
                "perAppRouting": {
                    "mode": "allow",
                    "packages": ["com.example.b", "com.example.a", "com.example.b"]
                }
            }
        }))
        .unwrap();
        let policy = cfg.settings.per_app_routing().unwrap();
        assert_eq!(policy.packages, vec!["com.example.a", "com.example.b"]);
        assert!(!policy.include_root);
        assert!(policy.all_users);

        let invalid_cfg: LocalConfig = serde_json::from_value(json!({
            "settings": {
                "perAppRouting": {
                    "mode": "exclude",
                    "packages": ["bad/pkg"]
                }
            }
        }))
        .unwrap();
        assert!(invalid_cfg.settings.per_app_routing().is_err());
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn parses_port_forwarding_alongside_upnp_port_mapping() {
        let cfg: LocalConfig = serde_json::from_value(json!({
            "settings": {
                "portMappingEnabled": false,
                "portForwarding": {
                    "enabled": true,
                    "allowedSources": ["10.244.4.9/24"],
                    "rules": [
                        {
                            "protocol": "both",
                            "listenPort": 31022,
                            "targetAddress": "127.0.0.1",
                            "targetPort": 30022
                        }
                    ]
                }
            }
        }))
        .unwrap();
        assert!(cfg.settings.ports().mapped.is_none());
        let fwd = cfg.settings.port_forwarding().unwrap();
        assert!(fwd.enabled);
        assert_eq!(fwd.allowed_sources, vec!["10.244.4.0/24"]);
        assert_eq!(fwd.rules.len(), 1);
    }
}
