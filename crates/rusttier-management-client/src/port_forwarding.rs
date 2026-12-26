//! Configure and inspect optional TCP/UDP port forwarding bound to RustTier virtual interfaces.

use std::collections::BTreeSet;
use std::error::Error;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hyper::body::Bytes;
use hyper::{Method, StatusCode};
use serde::{Deserialize, Serialize};

use crate::{ManagementClient, success_body};

/// Maximum number of forwarding rules accepted in one configuration.
pub const MAX_PORT_FORWARD_RULES: usize = 32;

/// Maximum inclusive span (`end - start + 1`) of a single port range rule.
pub const MAX_PORT_RANGE_SPAN: u16 = 16;

/// Maximum total number of forwarded ports summed across all rules.
pub const MAX_TOTAL_FORWARDED_PORTS: usize = 128;

/// Maximum number of CIDR entries allowed in `allowedSources`.
pub const MAX_ALLOWED_SOURCES: usize = 32;

/// Maximum character length of a rule's optional human-readable label.
pub const MAX_RULE_LABEL_LEN: usize = 64;

/// Transport protocol forwarded by a [`PortForwardRule`].
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PortForwardProtocol {
    /// Forward TCP connections only.
    #[default]
    Tcp,
    /// Forward UDP datagrams only.
    Udp,
    /// Forward both TCP connections and UDP datagrams.
    Both,
}

impl PortForwardProtocol {
    /// Whether this protocol selection includes TCP.
    pub const fn includes_tcp(self) -> bool {
        matches!(self, Self::Tcp | Self::Both)
    }

    /// Whether this protocol selection includes UDP.
    pub const fn includes_udp(self) -> bool {
        matches!(self, Self::Udp | Self::Both)
    }

    /// Whether two protocol selections overlap on TCP or UDP.
    pub const fn overlaps(self, other: Self) -> bool {
        (self.includes_tcp() && other.includes_tcp())
            || (self.includes_udp() && other.includes_udp())
    }
}

fn default_true() -> bool {
    true
}

fn default_target_address() -> IpAddr {
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

/// One TCP/UDP forwarding rule listening exclusively on active RustTier virtual interfaces.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct PortForwardRule {
    /// Transport protocol selection (`tcp`, `udp`, or `both`).
    pub protocol: PortForwardProtocol,
    /// Starting listen port on every active RustTier virtual interface.
    pub listen_port: u16,
    /// Optional inclusive ending listen port for a contiguous range (max span 16).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port_end: Option<u16>,
    /// Unicast destination IPv4 or IPv6 address (loopback, LAN, bridge, RT, or public).
    #[serde(default = "default_target_address")]
    pub target_address: IpAddr,
    /// Starting destination port corresponding to `listen_port`.
    pub target_port: u16,
    /// Whether this rule is enabled when the top-level forwarding switch is on.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional label shown in CLI and UI listings.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
}

impl Default for PortForwardRule {
    fn default() -> Self {
        Self {
            protocol: PortForwardProtocol::Tcp,
            listen_port: 0,
            listen_port_end: None,
            target_address: default_target_address(),
            target_port: 0,
            enabled: true,
            label: String::new(),
        }
    }
}

impl PortForwardRule {
    /// Inclusive ending listen port (`listen_port` when `listen_port_end` is `None`).
    pub fn listen_end(&self) -> u16 {
        self.listen_port_end.unwrap_or(self.listen_port)
    }

    /// Number of ports covered by this rule.
    pub fn port_count(&self) -> usize {
        usize::from(self.listen_end().saturating_sub(self.listen_port)) + 1
    }

    /// Inclusive ending destination port.
    pub fn target_end(&self) -> Option<u16> {
        let span = self.listen_end().checked_sub(self.listen_port)?;
        self.target_port.checked_add(span)
    }

    /// Validate whether `address` is a permitted unicast target IP.
    ///
    /// Allows loopback, private, container/bridge, virtual-network, and global unicast IPv4/IPv6
    /// addresses while rejecting unspecified, multicast, broadcast, and IPv6 link-local targets.
    pub fn is_valid_target_address(address: IpAddr) -> bool {
        match address {
            IpAddr::V4(ip) => !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast(),
            IpAddr::V6(ip) => {
                !ip.is_unspecified() && !ip.is_multicast() && !ip.is_unicast_link_local()
            }
        }
    }

    /// Validate and canonicalize this rule.
    pub fn normalized(self) -> Result<Self, String> {
        if self.listen_port == 0 {
            return Err("listenPort must be between 1 and 65535".into());
        }
        let listen_end = self.listen_end();
        if listen_end < self.listen_port {
            return Err("listenPortEnd must be greater than or equal to listenPort".into());
        }
        let span = listen_end - self.listen_port;
        if span >= MAX_PORT_RANGE_SPAN {
            return Err(format!(
                "port range span must be at most {MAX_PORT_RANGE_SPAN} ports"
            ));
        }
        if self.target_port == 0 {
            return Err("targetPort must be between 1 and 65535".into());
        }
        if self.target_port.checked_add(span).is_none() {
            return Err("target port range exceeds 65535".into());
        }
        if !Self::is_valid_target_address(self.target_address) {
            return Err(format!("invalid targetAddress {:?}", self.target_address));
        }
        let label = self.label.trim().to_owned();
        if label.chars().count() > MAX_RULE_LABEL_LEN {
            return Err(format!(
                "rule label must be at most {MAX_RULE_LABEL_LEN} characters"
            ));
        }
        if label.chars().any(char::is_control) {
            return Err("rule label must not contain control characters".into());
        }
        Ok(Self {
            protocol: self.protocol,
            listen_port: self.listen_port,
            listen_port_end: (listen_end != self.listen_port).then_some(listen_end),
            target_address: self.target_address,
            target_port: self.target_port,
            enabled: self.enabled,
            label,
        })
    }

    /// Whether this rule's `(protocol, listen port range)` conflicts with `other`.
    pub fn conflicts_with(&self, other: &Self) -> bool {
        self.protocol.overlaps(other.protocol)
            && self.listen_port <= other.listen_end()
            && other.listen_port <= self.listen_end()
    }
}

/// Parsed CIDR prefix supporting IPv4 `/0..=32` and IPv6 `/0..=128` without extra crates.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct SourcePrefix {
    network: IpAddr,
    prefix_len: u8,
}

impl SourcePrefix {
    /// Parse and canonicalize a CIDR prefix string (host bits are masked to zero).
    pub fn parse_cidr(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let (addr_str, len_str) = trimmed
            .split_once('/')
            .ok_or_else(|| format!("invalid CIDR source prefix {trimmed:?}"))?;
        if len_str.is_empty() || !len_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("invalid CIDR prefix length in {trimmed:?}"));
        }
        let prefix_len: u8 = len_str
            .parse()
            .map_err(|_| format!("invalid CIDR prefix length in {trimmed:?}"))?;
        let addr: IpAddr = addr_str
            .parse()
            .map_err(|_| format!("invalid IP address in CIDR prefix {trimmed:?}"))?;
        let network = match addr {
            IpAddr::V4(ip) => {
                if prefix_len > 32 {
                    return Err(format!("IPv4 prefix length out of range in {trimmed:?}"));
                }
                let bits = u32::from(ip);
                let mask = if prefix_len == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix_len)
                };
                IpAddr::V4(Ipv4Addr::from(bits & mask))
            }
            IpAddr::V6(ip) => {
                if prefix_len > 128 {
                    return Err(format!("IPv6 prefix length out of range in {trimmed:?}"));
                }
                let bits = u128::from(ip);
                let mask = if prefix_len == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix_len)
                };
                IpAddr::V6(Ipv6Addr::from(bits & mask))
            }
        };
        Ok(Self {
            network,
            prefix_len,
        })
    }

    /// Return whether `addr` falls within this prefix.
    pub fn contains(&self, addr: IpAddr) -> bool {
        match (self.network, addr) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = if self.prefix_len == 0 {
                    0
                } else {
                    u32::MAX << (32 - self.prefix_len)
                };
                (u32::from(ip) & mask) == u32::from(net)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = if self.prefix_len == 0 {
                    0
                } else {
                    u128::MAX << (128 - self.prefix_len)
                };
                (u128::from(ip) & mask) == u128::from(net)
            }
            _ => false,
        }
    }

    /// Canonical `address/prefixLen` string representation.
    pub fn to_cidr_string(self) -> String {
        format!("{}/{}", self.network, self.prefix_len)
    }
}

/// Persistent port-forwarding configuration stored in `local.conf` under `settings.portForwarding`.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct PortForwardConfig {
    /// Master switch enabling or disabling all forwarding listeners.
    pub enabled: bool,
    /// An explicit empty list allows any authorized source reaching a RustTier interface.
    /// Always serialize it so a deliberate clear differs from a legacy omitted filter.
    #[serde(default)]
    pub allowed_sources: Vec<String>,
    /// Configured forwarding rules.
    pub rules: Vec<PortForwardRule>,
}

impl PortForwardConfig {
    /// Validate, canonicalize, and check rule overlaps across this configuration.
    pub fn normalized(self) -> Result<Self, String> {
        if self.rules.len() > MAX_PORT_FORWARD_RULES {
            return Err(format!(
                "port forwarding supports at most {MAX_PORT_FORWARD_RULES} rules"
            ));
        }
        if self.allowed_sources.len() > MAX_ALLOWED_SOURCES {
            return Err(format!(
                "allowedSources supports at most {MAX_ALLOWED_SOURCES} CIDR entries"
            ));
        }
        let mut prefixes = BTreeSet::new();
        for entry in &self.allowed_sources {
            prefixes.insert(SourcePrefix::parse_cidr(entry)?);
        }
        let allowed_sources: Vec<String> = prefixes
            .into_iter()
            .map(SourcePrefix::to_cidr_string)
            .collect();

        let mut rules = Vec::with_capacity(self.rules.len());
        let mut total_ports = 0usize;
        for rule in self.rules {
            let normalized = rule.normalized()?;
            total_ports += normalized.port_count();
            if total_ports > MAX_TOTAL_FORWARDED_PORTS {
                return Err(format!(
                    "port forwarding supports at most {MAX_TOTAL_FORWARDED_PORTS} total ports"
                ));
            }
            if let Some(existing) = rules
                .iter()
                .find(|existing: &&PortForwardRule| existing.conflicts_with(&normalized))
            {
                return Err(format!(
                    "forwarding rule listen port {} overlaps existing rule listen port {}",
                    normalized.listen_port, existing.listen_port
                ));
            }
            rules.push(normalized);
        }

        Ok(Self {
            enabled: self.enabled,
            allowed_sources,
            rules,
        })
    }

    /// Parse `allowed_sources` into typed prefixes for packet admission checks.
    pub fn parsed_sources(&self) -> Result<Vec<SourcePrefix>, String> {
        self.allowed_sources
            .iter()
            .map(|entry| SourcePrefix::parse_cidr(entry))
            .collect()
    }
}

/// Active RustTier interface address where forwarding listeners are bound.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PortForwardBoundEndpoint {
    /// Virtual interface name (for example `ztaaaaaaab`).
    pub interface: String,
    /// Bound unicast IPv4 or IPv6 virtual address on that interface.
    pub address: IpAddr,
}

/// Live runtime state reported alongside a [`PortForwardConfig`].
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct PortForwardActive {
    /// Whether forwarding is enabled with at least one enabled rule.
    pub active: bool,
    /// Number of TCP and UDP listener sockets currently bound on RustTier interfaces.
    pub active_listeners: usize,
    /// Distinct RustTier interface/address pairs currently bound by forwarding listeners.
    pub bound_endpoints: Vec<PortForwardBoundEndpoint>,
    /// Per-listener bind or runtime errors that did not prevent other listeners from running.
    pub rule_errors: Vec<String>,
    /// Non-fatal warnings (such as no active virtual addresses yet or skipped self-loops).
    pub warnings: Vec<String>,
    /// Last reconciliation error, if any.
    pub last_error: Option<String>,
}

/// Combined port-forwarding configuration and confirmed runtime status returned by the daemon.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct PortForwardStatus {
    /// Configured port-forwarding policy.
    #[serde(flatten)]
    pub config: PortForwardConfig,
    /// Live listener status.
    pub active: PortForwardActive,
}

/// Configuration and its revision taken from a single management response.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PortForwardSnapshot {
    /// Returned configuration and listener information.
    pub status: PortForwardStatus,
    /// Quoted HTTP entity tag for conditional writes, absent on older daemons.
    pub etag: Option<String>,
}

/// Error returned when applying a [`PortForwardEdit`] delta to a configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PortForwardEditError {
    /// Target rule did not match any existing rule.
    NotFound(String),
    /// Resulting configuration failed validation or overlap checks.
    Invalid(String),
}

impl std::fmt::Display for PortForwardEditError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(message) | Self::Invalid(message) => f.write_str(message),
        }
    }
}

impl Error for PortForwardEditError {}

/// Incremental atomic edit for `PATCH /config/port-forwarding`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "op", rename_all = "camelCase", deny_unknown_fields)]
pub enum PortForwardEdit {
    /// Enable or disable all forwarding listeners.
    SetEnabled {
        /// Whether forwarding listeners should be active.
        enabled: bool,
    },
    /// Insert or replace a rule matching the same protocol and listen range.
    UpsertRule {
        /// Rule to insert or replace.
        rule: PortForwardRule,
    },
    /// Remove the rule matching the exact protocol and listen range.
    RemoveRule {
        /// Transport protocol of the rule to remove.
        protocol: PortForwardProtocol,
        /// Starting listen port of the rule to remove.
        #[serde(rename = "listenPort")]
        listen_port: u16,
        /// Optional inclusive ending listen port of the rule to remove.
        #[serde(default, rename = "listenPortEnd")]
        listen_port_end: Option<u16>,
    },
    /// Replace the optional source CIDR allowlist.
    SetAllowedSources {
        /// Required list. Only an explicit empty list clears the CIDR filter.
        #[serde(rename = "allowedSources")]
        allowed_sources: Vec<String>,
    },
    /// Reset port forwarding to disabled with no rules or source restrictions.
    Clear,
}

impl PortForwardEdit {
    /// Apply this delta onto `current` and return the validated normalized result.
    pub fn apply_to(
        &self,
        current: &PortForwardConfig,
    ) -> Result<PortForwardConfig, PortForwardEditError> {
        let mut next = current.clone();
        match self {
            Self::SetEnabled { enabled } => {
                next.enabled = *enabled;
            }
            Self::UpsertRule { rule } => {
                let rule = rule
                    .clone()
                    .normalized()
                    .map_err(PortForwardEditError::Invalid)?;
                next.rules.retain(|existing| {
                    !(existing.protocol == rule.protocol
                        && existing.listen_port == rule.listen_port
                        && existing.listen_end() == rule.listen_end())
                });
                next.rules.push(rule);
            }
            Self::RemoveRule {
                protocol,
                listen_port,
                listen_port_end,
            } => {
                let listen_end = listen_port_end.unwrap_or(*listen_port);
                let before = next.rules.len();
                next.rules.retain(|existing| {
                    !(existing.protocol == *protocol
                        && existing.listen_port == *listen_port
                        && existing.listen_end() == listen_end)
                });
                if next.rules.len() == before {
                    return Err(PortForwardEditError::NotFound(
                        "no matching forwarding rule found".into(),
                    ));
                }
            }
            Self::SetAllowedSources { allowed_sources } => {
                next.allowed_sources = allowed_sources.clone();
            }
            Self::Clear => {
                next = PortForwardConfig::default();
            }
        }
        next.normalized().map_err(PortForwardEditError::Invalid)
    }
}

impl ManagementClient {
    /// Read the daemon's current port-forwarding configuration and live listener status.
    ///
    /// Returns `None` when the daemon does not expose this endpoint or does not support it.
    pub async fn port_forwarding(&self) -> Result<Option<PortForwardStatus>, Box<dyn Error>> {
        Ok(self
            .port_forwarding_snapshot()
            .await?
            .map(|snapshot| snapshot.status))
    }

    /// Read the forwarding status and ETag together. Keep this ETag with the
    /// edited draft when using [`Self::set_port_forwarding_if_match`].
    pub async fn port_forwarding_snapshot(
        &self,
    ) -> Result<Option<PortForwardSnapshot>, Box<dyn Error>> {
        let response = self
            .send(self.request(Method::GET, "/config/port-forwarding", None)?)
            .await?;
        if matches!(
            response.status(),
            StatusCode::NOT_FOUND | StatusCode::NOT_IMPLEMENTED
        ) {
            return Ok(None);
        }
        let etag = response
            .headers()
            .get(hyper::header::ETAG)
            .map(|header| header.to_str().map(str::to_owned))
            .transpose()?;
        let status = serde_json::from_slice(&success_body(response).await?)?;
        Ok(Some(PortForwardSnapshot { status, etag }))
    }

    /// Persist and immediately reconcile a port-forwarding configuration on the daemon.
    pub async fn set_port_forwarding(
        &self,
        config: &PortForwardConfig,
    ) -> Result<PortForwardStatus, Box<dyn Error>> {
        self.set_port_forwarding_if_match(config, None).await
    }

    /// Persist a full port-forwarding configuration, optionally guarded by an `If-Match` ETag.
    pub async fn set_port_forwarding_if_match(
        &self,
        config: &PortForwardConfig,
        if_match: Option<&str>,
    ) -> Result<PortForwardStatus, Box<dyn Error>> {
        let body = Bytes::from(serde_json::to_vec(config)?);
        let mut request = self.request(Method::PUT, "/config/port-forwarding", Some(body))?;
        if let Some(etag) = if_match {
            request
                .headers_mut()
                .insert(hyper::header::IF_MATCH, etag.parse()?);
        }
        let response = self.send(request).await?;
        Ok(serde_json::from_slice(&success_body(response).await?)?)
    }

    /// Atomically apply one incremental port-forwarding change on the daemon.
    pub async fn edit_port_forwarding(
        &self,
        edit: &PortForwardEdit,
    ) -> Result<PortForwardStatus, Box<dyn Error>> {
        self.edit_port_forwarding_if_match(edit, None).await
    }

    /// Submit a delta conditional on an optional revision from [`Self::port_forwarding_snapshot`].
    pub async fn edit_port_forwarding_if_match(
        &self,
        edit: &PortForwardEdit,
        if_match: Option<&str>,
    ) -> Result<PortForwardStatus, Box<dyn Error>> {
        let body = Bytes::from(serde_json::to_vec(edit)?);
        let mut request = self.request(Method::PATCH, "/config/port-forwarding", Some(body))?;
        if let Some(etag) = if_match {
            request
                .headers_mut()
                .insert(hyper::header::IF_MATCH, etag.parse()?);
        }
        let response = self.send(request).await?;
        Ok(serde_json::from_slice(&success_body(response).await?)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn forwarding_revision_stays_with_the_retrieved_config() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        let client = ManagementClient::from_credentials(
            address.ip(),
            std::path::Path::new("."),
            std::num::NonZeroU16::new(address.port()),
            Some("test"),
        )
        .unwrap();
        let task = tokio::spawn(async move {
            for method in ["GET", "PATCH", "PUT"] {
                let (mut stream, _) = server.accept().await.unwrap();
                let mut buf = Vec::new();
                while !buf.ends_with(b"\r\n\r\n") {
                    buf.push(stream.read_u8().await.unwrap());
                }
                let header = String::from_utf8(buf).unwrap();
                assert!(header.starts_with(&format!("{method} /config/port-forwarding ")));
                if method != "GET" {
                    assert!(header.to_ascii_lowercase().contains("if-match: \"v1\""));
                    let length = header
                        .lines()
                        .find_map(|h| {
                            h.to_ascii_lowercase()
                                .strip_prefix("content-length: ")
                                .map(|n| n.parse::<usize>().unwrap())
                        })
                        .unwrap();
                    stream.read_exact(&mut vec![0; length]).await.unwrap();
                }
                stream.write_all(b"HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nContent-Length: 16\r\n\r\n{\"enabled\":true}").await.unwrap();
            }
        });
        let snapshot = client.port_forwarding_snapshot().await.unwrap().unwrap();
        assert!(snapshot.status.config.enabled);
        assert_eq!(snapshot.etag.as_deref(), Some("\"v1\""));
        client
            .edit_port_forwarding_if_match(
                &PortForwardEdit::SetEnabled { enabled: true },
                snapshot.etag.as_deref(),
            )
            .await
            .unwrap();
        client
            .set_port_forwarding_if_match(&snapshot.status.config, snapshot.etag.as_deref())
            .await
            .unwrap();
        task.await.unwrap();
    }

    #[test]
    fn round_trips_camel_case_wire_contract_and_canonicalizes() {
        let raw = r#"{
            "enabled": true,
            "allowedSources": ["10.244.4.99/24", "fd18:1234::55/64", "10.244.4.0/24"],
            "rules": [
                {
                    "protocol": "both",
                    "listenPort": 31022,
                    "listenPortEnd": 31022,
                    "targetAddress": "127.0.0.1",
                    "targetPort": 30022,
                    "label": "  ssh  "
                },
                {
                    "protocol": "udp",
                    "listenPort": 31222,
                    "listenPortEnd": 31224,
                    "targetAddress": "10.10.4.20",
                    "targetPort": 22000
                }
            ]
        }"#;
        let cfg: PortForwardConfig = serde_json::from_str(raw).unwrap();
        let normalized = cfg.normalized().unwrap();
        assert_eq!(
            normalized.allowed_sources,
            vec!["10.244.4.0/24", "fd18:1234::/64"]
        );
        assert_eq!(normalized.rules[0].listen_port_end, None);
        assert_eq!(normalized.rules[0].label, "ssh");
        assert!(normalized.rules[0].enabled);

        let status = PortForwardStatus {
            config: normalized,
            active: PortForwardActive {
                active: true,
                active_listeners: 5,
                bound_endpoints: vec![PortForwardBoundEndpoint {
                    interface: "ztaaaaaaab".into(),
                    address: "10.244.4.1".parse().unwrap(),
                }],
                ..Default::default()
            },
        };
        let encoded = serde_json::to_value(&status).unwrap();
        assert_eq!(encoded["enabled"], true);
        assert_eq!(encoded["allowedSources"][0], "10.244.4.0/24");
        assert_eq!(encoded["rules"][0]["protocol"], "both");
        assert!(encoded["rules"][0].get("listenPortEnd").is_none());
        assert_eq!(encoded["active"]["activeListeners"], 5);
        assert_eq!(
            encoded["active"]["boundEndpoints"][0]["interface"],
            "ztaaaaaaab"
        );
        let decoded: PortForwardStatus = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded, status);
    }

    #[test]
    fn clearing_sources_requires_an_explicit_empty_list() {
        assert_eq!(
            serde_json::to_value(PortForwardConfig::default()).unwrap()["allowedSources"],
            serde_json::json!([])
        );
        assert!(
            serde_json::from_str::<PortForwardEdit>(
                r#"{"op":"setEnabled","enabled":true,"allowedSource":[]}"#
            )
            .is_err()
        );
        for raw in [
            r#"{"op":"setAllowedSources"}"#,
            r#"{"op":"setAllowedSources","allowedSources":null}"#,
            r#"{"op":"setAllowedSources","allowedSource":[]}"#,
        ] {
            assert!(serde_json::from_str::<PortForwardEdit>(raw).is_err());
        }
        let mut config = PortForwardConfig::default();
        for entry in ["", "  "] {
            config.allowed_sources = vec![entry.into()];
            assert!(config.clone().normalized().is_err());
            assert!(config.parsed_sources().is_err());
        }
        config.allowed_sources = vec!["192.0.2.0/24".into()];
        let clear = PortForwardEdit::SetAllowedSources {
            allowed_sources: Vec::new(),
        };
        assert_eq!(
            serde_json::to_value(&clear).unwrap(),
            serde_json::json!({"op": "setAllowedSources", "allowedSources": []})
        );
        assert!(clear.apply_to(&config).unwrap().allowed_sources.is_empty());
    }

    #[test]
    fn port_forward_edit_round_trips_and_applies_deltas() {
        let initial = PortForwardConfig::default();
        let enabled = PortForwardEdit::SetEnabled { enabled: true }
            .apply_to(&initial)
            .unwrap();
        assert!(enabled.enabled);

        let ssh = PortForwardRule {
            protocol: PortForwardProtocol::Tcp,
            listen_port: 31022,
            listen_port_end: None,
            target_address: "127.0.0.1".parse().unwrap(),
            target_port: 30022,
            enabled: true,
            label: "ssh".into(),
        };
        let with_ssh = PortForwardEdit::UpsertRule { rule: ssh.clone() }
            .apply_to(&enabled)
            .unwrap();
        assert_eq!(with_ssh.rules, vec![ssh]);

        let with_sources = PortForwardEdit::SetAllowedSources {
            allowed_sources: vec!["10.244.4.9/24".into()],
        }
        .apply_to(&with_ssh)
        .unwrap();
        assert_eq!(with_sources.allowed_sources, vec!["10.244.4.0/24"]);

        let missing = PortForwardEdit::RemoveRule {
            protocol: PortForwardProtocol::Udp,
            listen_port: 31022,
            listen_port_end: None,
        }
        .apply_to(&with_sources)
        .unwrap_err();
        assert!(matches!(missing, PortForwardEditError::NotFound(_)));

        let removed = PortForwardEdit::RemoveRule {
            protocol: PortForwardProtocol::Tcp,
            listen_port: 31022,
            listen_port_end: None,
        }
        .apply_to(&with_sources)
        .unwrap();
        assert!(removed.rules.is_empty());

        let cleared = PortForwardEdit::Clear.apply_to(&with_sources).unwrap();
        assert_eq!(cleared, PortForwardConfig::default());

        for edit in [
            PortForwardEdit::SetEnabled { enabled: true },
            PortForwardEdit::RemoveRule {
                protocol: PortForwardProtocol::Both,
                listen_port: 31022,
                listen_port_end: Some(31023),
            },
            PortForwardEdit::SetAllowedSources {
                allowed_sources: vec!["10.0.0.0/8".into()],
            },
            PortForwardEdit::Clear,
        ] {
            let encoded = serde_json::to_string(&edit).unwrap();
            let decoded: PortForwardEdit = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, edit);
        }
    }

    #[test]
    fn rejects_overlaps_bad_ranges_and_invalid_targets() {
        let base = PortForwardRule {
            protocol: PortForwardProtocol::Both,
            listen_port: 31022,
            listen_port_end: Some(31025),
            target_address: "127.0.0.1".parse().unwrap(),
            target_port: 30022,
            enabled: true,
            label: String::new(),
        };
        assert!(
            PortForwardConfig {
                enabled: true,
                allowed_sources: Vec::new(),
                rules: vec![
                    base.clone(),
                    PortForwardRule {
                        protocol: PortForwardProtocol::Udp,
                        listen_port: 31025,
                        enabled: false,
                        ..base.clone()
                    },
                ],
            }
            .normalized()
            .is_err()
        );

        for bad_target in [
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "ff02::1",
            "255.255.255.255",
            "fe80::1",
        ] {
            assert!(
                PortForwardRule {
                    target_address: bad_target.parse().unwrap(),
                    ..base.clone()
                }
                .normalized()
                .is_err(),
                "expected invalid target {bad_target}"
            );
        }

        for good_target in [
            "127.0.0.1",
            "::1",
            "10.10.4.20",
            "10.244.4.10",
            "192.0.2.5",
            "2001:db8::5",
        ] {
            assert!(
                PortForwardRule {
                    target_address: good_target.parse().unwrap(),
                    ..base.clone()
                }
                .normalized()
                .is_ok(),
                "expected valid target {good_target}"
            );
        }

        assert!(
            PortForwardRule {
                listen_port: 1000,
                listen_port_end: Some(1016),
                target_port: 2000,
                ..base.clone()
            }
            .normalized()
            .is_err()
        );
        assert!(
            PortForwardRule {
                listen_port: 1000,
                listen_port_end: Some(1002),
                target_port: 65534,
                ..base
            }
            .normalized()
            .is_err()
        );
        assert!(SourcePrefix::parse_cidr("10.244.4.0/33").is_err());
        assert!(SourcePrefix::parse_cidr("fd18::/129").is_err());
        let p6 = SourcePrefix::parse_cidr("2001:db8:1::99/48").unwrap();
        assert_eq!(p6.to_cidr_string(), "2001:db8:1::/48");
        assert!(p6.contains("2001:db8:1:abcd::1".parse().unwrap()));
        assert!(!p6.contains("2001:db8:2::1".parse().unwrap()));
        assert!(!p6.contains("10.0.0.1".parse().unwrap()));
    }
}
