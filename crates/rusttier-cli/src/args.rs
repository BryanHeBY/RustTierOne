//! Parses connection options, commands, and legacy ZeroTier argument forms.

use std::ffi::OsString;
use std::net::IpAddr;
use std::num::NonZeroU16;
use std::path::PathBuf;
use std::str::FromStr;

use clap::{Parser, Subcommand};
use hyper::http::uri::PathAndQuery;

#[derive(Parser)]
#[command(version, about, arg_required_else_help = true)]
pub(super) struct Options {
    /// Print the pinned ZeroTier One version.
    #[arg(short = 'v', global = true)]
    pub(super) upstream_version: bool,
    /// Directory containing the daemon's port and authentication files.
    #[arg(
        short = 'D',
        long,
        global = true,
        default_value_os_t = crate::default_state_dir()
    )]
    pub(super) state_dir: PathBuf,
    /// Override the port published by the daemon.
    #[arg(short, long, global = true)]
    pub(super) port: Option<NonZeroU16>,
    /// IPv4 or IPv6 address of the daemon's HTTP API.
    #[arg(short = 'H', long, global = true, default_value = "127.0.0.1")]
    pub(super) host: IpAddr,
    /// Override the token from the state directory.
    #[arg(short = 'T', long, global = true)]
    pub(super) token: Option<String>,
    /// Use ZeroTier One's JSON mode for commands that support it.
    #[arg(short = 'j', global = true)]
    pub(super) upstream_json: bool,
    /// Print JSON, including typed properties, Moon state and diagnostics.
    #[arg(long, global = true)]
    pub(super) json: bool,
    /// GET an absolute API path and write the response body unchanged.
    #[arg(value_name = "PATH", value_parser = api_path)]
    pub(super) path: Option<PathAndQuery>,
    #[command(subcommand)]
    pub(super) command: Option<Command>,
}

#[derive(Subcommand)]
pub(super) enum Command {
    #[command(skip)]
    ApiPath(PathAndQuery),
    /// Show the node address, protocol version, and connectivity.
    Info,
    /// Show the node address, protocol version, and connectivity.
    Status,
    /// List optional extensions supported by the running daemon.
    Capabilities,
    /// Inspect or control the installed local system service.
    #[command(subcommand)]
    Service(ServiceCommand),
    /// Import saved ZeroTier One state into this RustTier installation.
    #[command(subcommand)]
    Migrate(crate::migration::Migration),
    /// Export a diagnostic report with node, network, peer and interface data.
    Dump {
        /// Destination file. Defaults to zerotier_dump.txt for text reports.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Test connectivity to one IP through the selected overlay network.
    #[cfg(feature = "network-probe")]
    Probe {
        #[arg(value_parser = hex_id::<16>)]
        id: String,
        address: IpAddr,
        /// Attempt a TCP connection to this port. The default is ICMP echo.
        #[arg(long)]
        tcp_port: Option<NonZeroU16>,
    },
    /// Measure latency and transfer rates on the current path to a RustTier peer.
    #[cfg(feature = "peer-speed-test")]
    SpeedTest {
        #[arg(value_parser = hex_id::<10>)]
        peer: String,
        #[command(flatten)]
        limits: SpeedTestLimits,
    },
    /// Show or persist whether this daemon responds to incoming speed tests.
    #[cfg(feature = "peer-speed-test")]
    SpeedTestResponder {
        /// Set true or false, or omit to read the setting.
        #[arg(value_parser = parse_setting_value)]
        enabled: Option<bool>,
    },
    /// Check whether an authorized peer responds to speed test requests.
    #[cfg(feature = "peer-speed-test")]
    SpeedTestSupport {
        #[arg(value_parser = hex_id::<10>)]
        peer: String,
        /// Shared authorized network. Defaults to a network known from the peer's credentials.
        #[arg(long, value_parser = hex_id::<16>)]
        network: Option<String>,
    },
    /// Measure one configured Moon endpoint over its exact physical path.
    #[cfg(all(feature = "moon-endpoints", feature = "peer-speed-test"))]
    SpeedTestMoon {
        #[arg(value_parser = moon_id)]
        id: String,
        /// Node ID of the Moon root offering the endpoint.
        #[arg(long, value_parser = hex_id::<10>)]
        root: String,
        /// The configured endpoint URL, including its protocol and port.
        #[arg(long)]
        endpoint: String,
        /// Pin one resolved socket address when the endpoint uses DNS.
        #[arg(long)]
        address: Option<std::net::SocketAddr>,
        #[command(flatten)]
        limits: SpeedTestLimits,
    },
    /// List known peers in the legacy script-readable format.
    #[command(name = "listpeers")]
    ListPeers,
    /// Show peer links, send and receive ages, and TCP relay status.
    Peers {
        /// Include a display-name column even before any names have been learned.
        #[cfg(feature = "peer-display-names")]
        #[arg(long, conflicts_with = "no_names")]
        names: bool,
        /// Hide peer display names and skip name discovery for this command.
        #[cfg(feature = "peer-display-names")]
        #[arg(long)]
        no_names: bool,
    },
    /// Show the JSON snapshot for a peer.
    Peer {
        #[arg(value_parser = hex_id::<10>)]
        id: String,
    },
    /// Show or set the name this node reports to authenticated RustTier peers.
    #[cfg(feature = "peer-display-names")]
    Name {
        #[arg(conflicts_with = "clear")]
        name: Option<String>,
        /// Stop reporting a name.
        #[arg(long)]
        clear: bool,
    },
    /// Show or set the private alias for a known or future peer.
    #[cfg(feature = "peer-display-names")]
    PeerAlias {
        #[arg(value_parser = hex_id::<10>)]
        id: String,
        #[arg(conflicts_with = "clear")]
        name: Option<String>,
        /// Use the peer's reported name again.
        #[arg(long)]
        clear: bool,
    },
    /// Inspect and manage multipath bonds.
    #[command(
        subcommand,
        after_help = "Also accepts bond <node-id> show and bond <node-id> rotate."
    )]
    Bond(BondCommand),
    /// List established bonds.
    #[command(name = "listbonds")]
    ListBonds,
    /// List joined virtual networks.
    #[command(name = "listnetworks", visible_alias = "networks")]
    ListNetworks,
    /// Show the JSON snapshot for a joined network.
    Network {
        #[arg(value_parser = hex_id::<16>)]
        id: String,
    },
    /// Read a network property or an address selection (ip, ip4, ip6, ip6plane, ip6prefix).
    Get {
        #[arg(value_parser = hex_id::<16>)]
        id: String,
        property: String,
    },
    /// Set allowManaged, allowGlobal, allowDefault, or allowDNS for a network.
    Set {
        #[arg(value_parser = hex_id::<16>)]
        id: String,
        #[arg(value_name = "PROPERTY[=VALUE]")]
        setting: NetworkSetting,
        #[arg(value_parser = parse_setting_value)]
        value: Option<bool>,
    },
    /// Request membership in a virtual network.
    Join {
        #[arg(default_value = "")]
        id: String,
    },
    /// Release membership in a virtual network.
    Leave {
        #[arg(default_value = "")]
        id: String,
    },
    /// Enable one saved network, or all saved networks.
    Enable {
        #[arg(value_name = "NETWORK|all", value_parser = membership_target)]
        target: String,
    },
    /// Pause one saved network, or all saved networks.
    Disable {
        #[arg(value_name = "NETWORK|all", value_parser = membership_target)]
        target: String,
    },
    /// List loaded Moon definitions and their stable endpoints.
    #[command(name = "listmoons", visible_alias = "moons")]
    ListMoons {
        /// Include locally saved names and pending seed requests.
        #[arg(long)]
        managed: bool,
    },
    /// Show the JSON definition for a Moon.
    Moon {
        #[arg(value_parser = moon_id)]
        id: String,
        /// Include local orbit state and the RustTier endpoint attachment.
        #[arg(long)]
        managed: bool,
    },
    /// Reread a signed Moon revision installed in the local state directory.
    ReloadMoon {
        #[arg(value_parser = moon_id)]
        id: String,
    },
    /// Diagnose physical UDP and TCP endpoints of a trusted Moon.
    #[cfg(feature = "moon-endpoints")]
    ProbeMoon {
        #[arg(value_parser = moon_id)]
        id: String,
        #[arg(long, value_parser = hex_id::<10>)]
        root: Option<String>,
        #[arg(long)]
        endpoint: Option<String>,
        #[arg(long, value_enum)]
        transport: Option<MoonTransport>,
    },
    /// View or set a Moon endpoint preference with automatic fallback.
    #[cfg(feature = "moon-endpoints")]
    MoonPreference {
        #[arg(value_parser = moon_id)]
        id: String,
        /// Root node ID for the preferred endpoint.
        #[arg(long, requires = "endpoint", conflicts_with = "auto", value_parser = hex_id::<10>)]
        root: Option<String>,
        /// Full URL of an endpoint configured for the selected root.
        #[arg(long, requires = "root", conflicts_with = "auto")]
        endpoint: Option<String>,
        /// Restore automatic endpoint selection.
        #[arg(long)]
        auto: bool,
    },
    /// Load a cached Moon or request its definition from a seed.
    Orbit {
        #[arg(value_parser = moon_id)]
        id: String,
        #[arg(value_parser = hex_id::<10>)]
        seed: Option<String>,
    },
    /// Remove a Moon from this node.
    Deorbit {
        #[arg(value_parser = moon_id)]
        id: String,
    },
    /// Manage optional TCP/UDP port forwarding bound only on RustTier virtual interfaces.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[command(subcommand)]
    PortForward(PortForwardCommand),
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, clap::ValueEnum)]
pub(super) enum PortForwardProtoArg {
    Tcp,
    Udp,
    Both,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl From<PortForwardProtoArg>
    for rusttier_management_client::port_forwarding::PortForwardProtocol
{
    fn from(value: PortForwardProtoArg) -> Self {
        match value {
            PortForwardProtoArg::Tcp => Self::Tcp,
            PortForwardProtoArg::Udp => Self::Udp,
            PortForwardProtoArg::Both => Self::Both,
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[derive(Subcommand)]
pub(super) enum PortForwardCommand {
    /// Show port-forwarding settings, bound virtual interfaces, and warnings.
    #[command(visible_alias = "list")]
    Show,
    /// Enable port forwarding on all active RustTier virtual interfaces.
    Enable,
    /// Disable port forwarding and close all forwarding listeners.
    Disable,
    /// Add or replace a forwarding rule.
    Add {
        /// Transport protocol to forward (tcp, udp, or both).
        #[arg(long, value_enum, default_value = "tcp")]
        proto: PortForwardProtoArg,
        /// Listen port or contiguous range (for example 31022 or 31022-31025).
        #[arg(long, value_parser = parse_port_range)]
        listen: (u16, Option<u16>),
        /// Destination IP:PORT (IPv6 must use brackets, e.g. [::1]:30022).
        #[arg(long)]
        target: std::net::SocketAddr,
        /// Optional label for the rule.
        #[arg(long, default_value = "")]
        label: String,
        /// Save the rule as disabled.
        #[arg(long)]
        disabled: bool,
    },
    /// Remove a forwarding rule by protocol and listen port range.
    Remove {
        #[arg(long, value_enum)]
        proto: PortForwardProtoArg,
        #[arg(long, value_parser = parse_port_range)]
        listen: (u16, Option<u16>),
    },
    /// Replace or clear the optional allowed source CIDR list.
    Sources {
        /// Source IPv4 or IPv6 CIDR prefixes allowed to reach mapped ports.
        #[arg(conflicts_with = "clear")]
        cidrs: Vec<String>,
        /// Allow any source reaching a RustTier virtual interface.
        #[arg(long)]
        clear: bool,
    },
    /// Remove all forwarding rules and disable forwarding.
    Clear,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn parse_port_range(raw: &str) -> Result<(u16, Option<u16>), String> {
    let trimmed = raw.trim();
    if let Some((start_s, end_s)) = trimmed.split_once('-') {
        let start: u16 = start_s
            .trim()
            .parse()
            .map_err(|_| format!("invalid port number in {raw:?}"))?;
        let end: u16 = end_s
            .trim()
            .parse()
            .map_err(|_| format!("invalid port number in {raw:?}"))?;
        if start == 0 || end < start {
            return Err(format!("invalid port range {raw:?}"));
        }
        Ok((start, (end != start).then_some(end)))
    } else {
        let port: u16 = trimmed
            .parse()
            .map_err(|_| format!("invalid port number {raw:?}"))?;
        if port == 0 {
            return Err("port must be between 1 and 65535".into());
        }
        Ok((port, None))
    }
}

#[cfg(feature = "moon-endpoints")]
#[derive(Clone, Copy, clap::ValueEnum)]
pub(super) enum MoonTransport {
    Udp,
    Tcp,
}

#[cfg(feature = "peer-speed-test")]
#[derive(clap::Args)]
pub(super) struct SpeedTestLimits {
    /// Choose an authenticated latency check, one transfer, or the full test.
    #[arg(long, value_enum, default_value = "both")]
    pub(super) mode: SpeedTestMode,
    /// Shared authorized network. Defaults to a network known from the peer's credentials.
    #[arg(long, value_parser = hex_id::<16>)]
    network: Option<String>,
    /// Transfer duration per direction, in milliseconds (250–10000).
    #[arg(long, value_parser = clap::value_parser!(u32).range(250..=10000))]
    duration_ms: Option<u32>,
    /// Optional per-direction application rate cap in bytes per second (16384–2097152).
    #[arg(long, value_parser = clap::value_parser!(u32).range(16384..=2097152))]
    max_bytes_per_second: Option<u32>,
    /// Optional per-direction application payload cap in bytes (1024–8388608).
    #[arg(long, value_parser = clap::value_parser!(u32).range(1024..=8388608))]
    max_bytes_per_direction: Option<u32>,
}

#[cfg(feature = "peer-speed-test")]
#[derive(Clone, Copy, Debug, Eq, PartialEq, clap::ValueEnum)]
pub(super) enum SpeedTestMode {
    Ping,
    Download,
    Upload,
    Both,
}

#[cfg(feature = "peer-speed-test")]
impl SpeedTestLimits {
    pub(super) fn measurement_mode(
        &self,
    ) -> Result<rusttier_management_client::peer_speed_test::PeerMeasurementMode, &'static str>
    {
        use rusttier_management_client::peer_speed_test::PeerMeasurementMode;
        if self.is_ping_with_transfer_limits() {
            return Err("Transfer limits do not apply to --mode ping");
        }
        Ok(match self.mode {
            SpeedTestMode::Ping => PeerMeasurementMode::Ping,
            SpeedTestMode::Download => PeerMeasurementMode::Download,
            SpeedTestMode::Upload => PeerMeasurementMode::Upload,
            SpeedTestMode::Both => PeerMeasurementMode::Both,
        })
    }

    fn is_ping_with_transfer_limits(&self) -> bool {
        self.mode == SpeedTestMode::Ping
            && (self.duration_ms.is_some()
                || self.max_bytes_per_second.is_some()
                || self.max_bytes_per_direction.is_some())
    }

    pub(super) fn request(
        &self,
    ) -> rusttier_management_client::peer_speed_test::PeerSpeedTestRequest {
        rusttier_management_client::peer_speed_test::PeerSpeedTestRequest {
            network_id: self.network.clone(),
            duration_ms: self.duration_ms,
            max_bytes_per_second: self.max_bytes_per_second,
            max_bytes_per_direction: self.max_bytes_per_direction,
        }
    }
}

impl Command {
    pub(super) fn requests_peer_names(&self) -> bool {
        #[cfg(feature = "peer-display-names")]
        {
            matches!(
                self,
                Self::Peers {
                    no_names: false,
                    ..
                } | Self::Peer { .. }
            )
        }
        #[cfg(not(feature = "peer-display-names"))]
        {
            false
        }
    }

    pub(super) fn forces_name_column(&self) -> bool {
        #[cfg(feature = "peer-display-names")]
        {
            matches!(self, Self::Peers { names: true, .. })
        }
        #[cfg(not(feature = "peer-display-names"))]
        {
            false
        }
    }
}

#[derive(Subcommand)]
pub(super) enum ServiceCommand {
    /// Show the service manager state.
    Status,
    /// Show the configured system startup policy.
    Startup,
    /// Start the installed service.
    Start,
    /// Stop the installed service.
    Stop,
    /// Restart the installed service.
    Restart,
    /// Enable startup at boot on Linux or Windows.
    Enable,
    /// Set manual startup on Linux or Windows.
    Disable,
}

impl ServiceCommand {
    pub(super) fn operation(self) -> Option<rusttier_management_client::service::Operation> {
        use rusttier_management_client::service::Operation;
        Some(match self {
            Self::Status => Operation::Status,
            Self::Startup => return None,
            Self::Start => Operation::Start,
            Self::Stop => Operation::Stop,
            Self::Restart => Operation::Restart,
            Self::Enable => Operation::Enable,
            Self::Disable => Operation::Disable,
        })
    }
}

#[derive(Subcommand)]
pub(super) enum BondCommand {
    /// List established bonds.
    List,
    /// Show the policy, path state, and link metrics for a peer.
    Show {
        #[arg(value_parser = hex_id::<10>)]
        id: String,
    },
    /// Switch an active-backup bond to the next available link.
    Rotate {
        #[arg(value_parser = hex_id::<10>)]
        id: String,
    },
    /// Set the wire MTU for bonded paths to an IP through a local interface.
    #[command(name = "setmtu")]
    SetMtu {
        #[arg(value_parser = clap::value_parser!(u32).range(..=999_999))]
        mtu: u32,
        #[arg(value_parser = interface_name)]
        interface: String,
        address: IpAddr,
    },
}

#[derive(Clone)]
pub(super) struct NetworkSetting {
    property: &'static str,
    value: Option<bool>,
}

impl FromStr for NetworkSetting {
    type Err = &'static str;

    fn from_str(setting: &str) -> Result<Self, Self::Err> {
        let (property, value) = setting
            .split_once('=')
            .map_or((setting, None), |(property, value)| (property, Some(value)));
        let property = ["allowManaged", "allowGlobal", "allowDefault", "allowDNS"]
            .into_iter()
            .find(|&name| name == property)
            .ok_or("unknown network setting")?;
        let value = value.map(parse_setting_value).transpose()?;
        Ok(Self { property, value })
    }
}

impl NetworkSetting {
    pub(super) fn resolve(
        &self,
        value: Option<bool>,
    ) -> Result<(&'static str, bool), &'static str> {
        match (self.value, value) {
            (Some(value), None) | (None, Some(value)) => Ok((self.property, value)),
            (None, None) => Err("expected PROPERTY=VALUE or PROPERTY VALUE"),
            (Some(_), Some(_)) => Err("network setting value supplied twice"),
        }
    }
}

fn parse_setting_value(value: &str) -> Result<bool, &'static str> {
    match value.to_ascii_lowercase().as_str() {
        "1" | "true" | "t" => Ok(true),
        "0" | "false" | "f" => Ok(false),
        _ => Err("expected true, false, 1, or 0"),
    }
}

fn membership_target(target: &str) -> Result<String, String> {
    if target.eq_ignore_ascii_case("all") {
        Ok("all".to_owned())
    } else {
        hex_id::<16>(target)
    }
}

pub(super) fn hex_id<const DIGITS: usize>(id: &str) -> Result<String, String> {
    if id.len() != DIGITS || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!("expected a {DIGITS}-digit hexadecimal ID"));
    }
    Ok(id.to_ascii_lowercase())
}

fn moon_id(id: &str) -> Result<String, String> {
    if id.bytes().all(|byte| byte == b'0') {
        return Err("Moon ID must be nonzero".into());
    }
    match id.len() {
        10 => hex_id::<10>(id),
        16 => hex_id::<16>(id),
        _ => Err("expected a 10- or 16-digit hexadecimal Moon ID".into()),
    }
}

fn interface_name(name: &str) -> Result<String, &'static str> {
    if name.is_empty()
        || matches!(name, "." | "..")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
    {
        return Err("expected a physical interface name");
    }
    Ok(name.to_owned())
}

fn api_path(value: &str) -> Result<PathAndQuery, &'static str> {
    if !value.starts_with('/') || value.starts_with("//") || value.contains('#') {
        return Err("expected an API path beginning with a single slash, without a URL fragment");
    }
    value.parse().map_err(|_| "invalid API path or query")
}

pub(super) fn parse(args: impl IntoIterator<Item = OsString>) -> Options {
    let mut args: Vec<_> = args.into_iter().collect();
    // The upstream peer-first bond syntax and the named subcommands share one parser.
    if let Some((bond, _)) = args.windows(3).enumerate().skip(1).find(|(_, words)| {
        words[0] == "bond"
            && words[1].to_str().is_some_and(|id| hex_id::<10>(id).is_ok())
            && matches!(words[2].to_str(), Some("show" | "rotate"))
    }) {
        args.swap(bond + 1, bond + 2);
    }
    Options::parse_from(args)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovers_the_platform_state_dir_unless_overridden() {
        let options = Options::try_parse_from(["rusttier-cli", "info"]).unwrap();
        assert_eq!(options.state_dir, crate::default_state_dir());
        let options = Options::try_parse_from(["rusttier-cli", "-D", "other-dir", "info"]).unwrap();
        assert_eq!(options.state_dir, PathBuf::from("other-dir"));
    }

    #[test]
    fn parses_baseline_commands_and_available_extensions() {
        for (args, available) in [
            (vec!["capabilities"], true),
            (vec!["listmoons"], true),
            (
                vec!["probe-moon", "123456789a"],
                cfg!(feature = "moon-endpoints"),
            ),
            (
                vec!["probe", "123456789a000001", "192.0.2.4"],
                cfg!(feature = "network-probe"),
            ),
            (vec!["name"], cfg!(feature = "peer-display-names")),
            (
                vec!["speed-test", "123456789a"],
                cfg!(feature = "peer-speed-test"),
            ),
            (
                vec!["speed-test-support", "123456789a"],
                cfg!(feature = "peer-speed-test"),
            ),
            (
                vec![
                    "speed-test-moon",
                    "123456789a",
                    "--root",
                    "123456789a",
                    "--endpoint",
                    "tcp://moon.example:443",
                    "--network",
                    "123456789a000001",
                ],
                cfg!(all(feature = "moon-endpoints", feature = "peer-speed-test")),
            ),
        ] {
            let parsed = Options::try_parse_from(
                std::iter::once("rusttier-cli").chain(args.iter().copied()),
            );
            assert_eq!(parsed.is_ok(), available, "{args:?}");
        }
    }

    #[test]
    fn parses_ids_and_rejects_invalid_path_segments() {
        let options =
            Options::try_parse_from(["rusttier-cli", "network", "123456789A000001", "-j"]).unwrap();
        assert!(options.upstream_json);
        assert!(
            matches!(options.command, Some(Command::Network { id }) if id == "123456789a000001")
        );
        assert!(Options::try_parse_from(["rusttier-cli", "network", "123456789/000001"]).is_err());
        assert!(Options::try_parse_from(["rusttier-cli", "-p", "0", "info"]).is_err());
    }

    #[test]
    fn parses_legacy_connection_switches_and_origin_form_paths() {
        let options = Options::try_parse_from([
            "rusttier-cli",
            "-H2001:db8::9",
            "-p9993",
            "-Tfixture",
            "/config?key=a%2Fb",
            "-j",
        ])
        .unwrap();
        assert_eq!(options.host, "2001:db8::9".parse::<IpAddr>().unwrap());
        assert_eq!(options.port.unwrap().get(), 9993);
        assert_eq!(options.token.as_deref(), Some("fixture"));
        assert_eq!(options.path.unwrap().as_str(), "/config?key=a%2Fb");
        assert!(options.command.is_none());
        assert!(options.upstream_json);
        for path in [
            "http://192.0.2.9/status",
            "//192.0.2.9/status",
            "/status#fragment",
            "/status admin",
        ] {
            assert!(Options::try_parse_from(["rusttier-cli", path]).is_err());
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn parses_port_forward_subcommands_including_ipv6_and_ranges() {
        let add_v4 = Options::try_parse_from([
            "rusttier-cli",
            "port-forward",
            "add",
            "--proto",
            "both",
            "--listen",
            "31022-31024",
            "--target",
            "127.0.0.1:30022",
            "--label",
            "ssh",
        ])
        .unwrap();
        assert!(matches!(
            add_v4.command,
            Some(Command::PortForward(PortForwardCommand::Add {
                proto: PortForwardProtoArg::Both,
                listen: (31022, Some(31024)),
                target,
                ref label,
                disabled: false,
            })) if target == "127.0.0.1:30022".parse().unwrap() && label == "ssh"
        ));

        let add_v6 = Options::try_parse_from([
            "rusttier-cli",
            "port-forward",
            "add",
            "--proto",
            "tcp",
            "--listen",
            "31222",
            "--target",
            "[::1]:22",
        ])
        .unwrap();
        assert!(matches!(
            add_v6.command,
            Some(Command::PortForward(PortForwardCommand::Add {
                proto: PortForwardProtoArg::Tcp,
                listen: (31222, None),
                target,
                ..
            })) if target == "[::1]:22".parse().unwrap()
        ));

        let clear_src =
            Options::try_parse_from(["rusttier-cli", "port-forward", "sources", "--clear"])
                .unwrap();
        assert!(matches!(
            clear_src.command,
            Some(Command::PortForward(PortForwardCommand::Sources {
                clear: true,
                ..
            }))
        ));

        assert!(
            Options::try_parse_from([
                "rusttier-cli",
                "port-forward",
                "add",
                "--listen",
                "31025-31022",
                "--target",
                "127.0.0.1:22",
            ])
            .is_err()
        );
    }
}

#[cfg(all(test, feature = "peer-speed-test"))]
mod speed_test_modes {
    use super::{Command, Options, SpeedTestMode};
    use clap::Parser;

    #[test]
    fn speed_test_responder_reads_or_sets_a_boolean() {
        for (value, expected) in [
            (None, None),
            (Some("true"), Some(true)),
            (Some("false"), Some(false)),
        ] {
            let mut args = vec!["rusttier-cli", "speed-test-responder"];
            args.extend(value);
            assert!(matches!(
                Options::try_parse_from(args).unwrap().command,
                Some(Command::SpeedTestResponder { enabled }) if enabled == expected
            ));
        }
        assert!(
            Options::try_parse_from(["rusttier-cli", "speed-test-responder", "maybe"]).is_err()
        );
    }

    #[test]
    fn speed_test_does_not_request_caps_unless_explicit() {
        for (args, cap) in [
            (&[][..], None),
            (&["--max-bytes-per-second", "65536"][..], Some(65_536)),
        ] {
            let mut command = vec![
                "rusttier-cli",
                "speed-test",
                "123456789a",
                "--duration-ms",
                "5000",
            ];
            command.extend_from_slice(args);
            let Some(Command::SpeedTest { limits, .. }) =
                Options::try_parse_from(command).unwrap().command
            else {
                panic!("expected speed-test command");
            };
            let request = limits.request();
            assert_eq!(request.duration_ms, Some(5_000));
            assert_eq!(request.max_bytes_per_second, cap);
            assert_eq!(request.max_bytes_per_direction, None);
        }
    }

    #[test]
    fn speed_test_mode_defaults_and_standalone_operations_parse() {
        for (flag, expected) in [
            (None, SpeedTestMode::Both),
            (Some("both"), SpeedTestMode::Both),
            (Some("ping"), SpeedTestMode::Ping),
            (Some("download"), SpeedTestMode::Download),
            (Some("upload"), SpeedTestMode::Upload),
        ] {
            let mut args = vec!["rusttier-cli", "speed-test", "123456789a"];
            if let Some(flag) = flag {
                args.extend(["--mode", flag]);
            }
            let options = Options::try_parse_from(args).unwrap();
            let Some(Command::SpeedTest { limits, .. }) = options.command else {
                panic!("expected speed-test command");
            };
            assert_eq!(limits.mode, expected);
        }
        let Some(Command::SpeedTest { limits, .. }) = Options::try_parse_from([
            "rusttier-cli",
            "speed-test",
            "123456789a",
            "--mode",
            "ping",
            "--duration-ms",
            "250",
        ])
        .unwrap()
        .command
        else {
            panic!("expected speed-test command");
        };
        assert!(limits.measurement_mode().is_err());
        assert!(
            Options::try_parse_from([
                "rusttier-cli",
                "speed-test",
                "123456789a",
                "--mode",
                "bogus"
            ])
            .is_err()
        );
    }
}
