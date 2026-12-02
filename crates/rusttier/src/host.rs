use std::ffi::{CStr, c_char};
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};

use rusttier_sys as ffi;

use crate::{BondDetails, BondPathMetrics, BondPolicy, NodeId, SocketInfo, net};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerRole {
    Leaf,
    Moon,
    Planet,
    Unknown(u32),
}

#[derive(Clone, Debug, PartialEq)]
pub struct PeerInfo {
    pub id: NodeId,
    pub version: Option<(u32, u32, u32)>,
    pub latency_ms: Option<u32>,
    pub role: PeerRole,
    pub bonded: bool,
    pub bond_policy: Option<BondPolicy>,
    pub bond_details: Option<BondDetails>,
    pub alive_links: u8,
    pub total_links: u8,
    pub paths: Vec<PeerPath>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PeerPath {
    pub remote: SocketAddr,
    pub last_send: u64,
    pub last_receive: u64,
    pub local_socket: u64,
    pub local_port: u16,
    pub trusted_path_id: u64,
    pub preferred: bool,
    pub expired: bool,
    pub interface: String,
    pub bonded: bool,
    pub eligible: bool,
    pub metrics: Option<BondPathMetrics>,
}

impl PeerInfo {
    pub(crate) fn from_native(peer: &ffi::ZT_Peer) -> Self {
        let paths = &peer.paths;
        Self {
            id: NodeId(peer.address),
            version: u32::try_from(peer.versionMajor).ok().and_then(|major| {
                Some((
                    major,
                    peer.versionMinor.try_into().ok()?,
                    peer.versionRev.try_into().ok()?,
                ))
            }),
            latency_ms: peer.latency.try_into().ok(),
            role: match peer.role {
                ffi::ZT_PEER_ROLE_LEAF => PeerRole::Leaf,
                ffi::ZT_PEER_ROLE_MOON => PeerRole::Moon,
                ffi::ZT_PEER_ROLE_PLANET => PeerRole::Planet,
                role => PeerRole::Unknown(role),
            },
            bonded: peer.isBonded,
            bond_policy: peer
                .isBonded
                .then(|| BondPolicy::from_native(peer.bondingPolicy))
                .flatten(),
            bond_details: None,
            alive_links: peer.numAliveLinks.try_into().unwrap_or_default(),
            total_links: peer.numTotalLinks.try_into().unwrap_or_default(),
            paths: paths[..paths.len().min(peer.pathCount as usize)]
                .iter()
                .filter_map(|path| {
                    Some(PeerPath {
                        remote: net::from_native(&path.address)?,
                        last_send: path.lastSend,
                        last_receive: path.lastReceive,
                        local_socket: path.localSocket,
                        local_port: path.localPort,
                        trusted_path_id: path.trustedPathId,
                        preferred: path.preferred != 0,
                        expired: path.expired != 0,
                        interface: native_string(&path.ifname),
                        bonded: path.bonded != 0,
                        eligible: path.eligible != 0,
                        metrics: peer.isBonded.then_some(BondPathMetrics {
                            latency_mean: path.latencyMean,
                            latency_variance: path.latencyVariance,
                            packet_loss_ratio: path.packetLossRatio,
                            packet_error_ratio: path.packetErrorRatio,
                            assigned_flow_count: path.assignedFlowCount,
                            link_speed: path.linkSpeed,
                            relative_quality: path.relativeQuality,
                        }),
                    })
                })
                .collect(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetworkStatus {
    RequestingConfiguration,
    Ok,
    AccessDenied,
    NotFound,
    PortError,
    ClientTooOld,
    AuthenticationRequired,
    Unknown(u32),
}

impl From<ffi::ZT_VirtualNetworkStatus> for NetworkStatus {
    fn from(status: ffi::ZT_VirtualNetworkStatus) -> Self {
        match status {
            ffi::ZT_NETWORK_STATUS_REQUESTING_CONFIGURATION => Self::RequestingConfiguration,
            ffi::ZT_NETWORK_STATUS_OK => Self::Ok,
            ffi::ZT_NETWORK_STATUS_ACCESS_DENIED => Self::AccessDenied,
            ffi::ZT_NETWORK_STATUS_NOT_FOUND => Self::NotFound,
            ffi::ZT_NETWORK_STATUS_PORT_ERROR => Self::PortError,
            ffi::ZT_NETWORK_STATUS_CLIENT_TOO_OLD => Self::ClientTooOld,
            ffi::ZT_NETWORK_STATUS_AUTHENTICATION_REQUIRED => Self::AuthenticationRequired,
            value => Self::Unknown(value),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AddressPrefix {
    pub address: IpAddr,
    pub prefix_len: u8,
}

impl AddressPrefix {
    fn from_native(address: &ffi::sockaddr_storage) -> Option<Self> {
        let address = net::from_native(address)?;
        let limit = if address.is_ipv4() { 32 } else { 128 };
        (address.port() <= limit).then(|| Self {
            address: address.ip(),
            prefix_len: address.port() as u8,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagedRoute {
    pub target: AddressPrefix,
    pub via: Option<IpAddr>,
    pub flags: u16,
    pub metric: u16,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagedDns {
    pub domain: String,
    pub servers: Vec<IpAddr>,
}

/// A multicast group subscribed by this node on a virtual network.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MulticastSubscription {
    pub mac: [u8; 6],
    /// Additional distinguishing information, usually zero except for IPv4 ARP groups.
    pub adi: u32,
}

/// Authentication data supplied by the network controller.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkSso {
    pub version: u64,
    /// Milliseconds since the Unix epoch. Zero means no expiration was supplied.
    pub expires_at_ms: u64,
    pub oidc: Option<OidcChallenge>,
}

/// OpenID Connect parameters for the authorization-code flow (SSO version 1).
#[derive(Clone, Eq, PartialEq)]
pub struct OidcChallenge {
    pub issuer_url: String,
    pub authorization_service_url: String,
    pub client_id: String,
    pub provider: String,
    pub nonce: String,
    pub state: String,
}

impl fmt::Debug for OidcChallenge {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OidcChallenge")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkConfig {
    pub id: u64,
    pub mac: [u8; 6],
    pub name: String,
    pub status: NetworkStatus,
    pub public: bool,
    pub mtu: u32,
    pub dhcp: bool,
    pub bridge: bool,
    pub broadcast_enabled: bool,
    pub port_error: i32,
    pub revision: u64,
    pub assigned_addresses: Vec<AddressPrefix>,
    pub routes: Vec<ManagedRoute>,
    /// The node's local multicast subscriptions reported by the native snapshot.
    pub multicast_subscriptions: Vec<MulticastSubscription>,
    pub dns: ManagedDns,
    pub authentication_url: String,
    pub sso: Option<NetworkSso>,
}

impl NetworkConfig {
    pub(crate) fn from_native(config: &ffi::ZT_VirtualNetworkConfig) -> Self {
        let addresses = &config.assignedAddresses;
        let routes = &config.routes;
        let subscriptions = &config.multicastSubscriptions;
        Self {
            id: config.nwid,
            mac: decode_mac(config.mac),
            name: native_string(&config.name),
            status: config.status.into(),
            public: config.type_ == ffi::ZT_NETWORK_TYPE_PUBLIC,
            mtu: config.mtu,
            dhcp: config.dhcp != 0,
            bridge: config.bridge != 0,
            broadcast_enabled: config.broadcastEnabled != 0,
            port_error: config.portError,
            revision: config.netconfRevision as _,
            assigned_addresses: addresses
                [..addresses.len().min(config.assignedAddressCount as usize)]
                .iter()
                .filter_map(AddressPrefix::from_native)
                .collect(),
            routes: routes[..routes.len().min(config.routeCount as usize)]
                .iter()
                .filter_map(|route| {
                    Some(ManagedRoute {
                        target: AddressPrefix::from_native(&route.target)?,
                        via: net::from_native(&route.via).map(|address| address.ip()),
                        flags: route.flags,
                        metric: route.metric,
                    })
                })
                .collect(),
            multicast_subscriptions: subscriptions[..subscriptions
                .len()
                .min(config.multicastSubscriptionCount as usize)]
                .iter()
                .map(|subscription| MulticastSubscription {
                    mac: decode_mac(subscription.mac),
                    adi: subscription.adi,
                })
                .collect(),
            dns: ManagedDns {
                domain: native_string(&config.dns.domain),
                servers: config
                    .dns
                    .server_addr
                    .iter()
                    .filter_map(|server| net::from_native(server).map(|address| address.ip()))
                    .collect(),
            },
            authentication_url: native_string(&config.authenticationURL),
            sso: config.ssoEnabled.then(|| NetworkSso {
                version: config.ssoVersion,
                expires_at_ms: u64::try_from(config.authenticationExpiryTime as i64).unwrap_or(0),
                oidc: (config.ssoVersion == 1).then(|| OidcChallenge {
                    issuer_url: native_string(&config.issuerURL),
                    authorization_service_url: native_string(&config.centralAuthURL),
                    client_id: native_string(&config.ssoClientID),
                    provider: native_string(&config.ssoProvider),
                    nonce: native_string(&config.ssoNonce),
                    state: native_string(&config.ssoState),
                }),
            }),
        }
    }
}

fn native_string(value: &[c_char]) -> String {
    // SAFETY: c_char is one byte wide and all bit patterns are valid u8.
    let bytes = unsafe { std::slice::from_raw_parts(value.as_ptr().cast::<u8>(), value.len()) };
    match CStr::from_bytes_until_nul(bytes) {
        Ok(value) => value.to_string_lossy().into_owned(),
        Err(_) => String::from_utf8_lossy(bytes).into_owned(),
    }
}

pub(crate) fn decode_mac(value: u64) -> [u8; 6] {
    let [_, _, a, b, c, d, e, f] = value.to_be_bytes();
    [a, b, c, d, e, f]
}

pub(crate) fn encode_mac([a, b, c, d, e, f]: [u8; 6]) -> u64 {
    u64::from_be_bytes([0, 0, a, b, c, d, e, f])
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PortOperation {
    Up,
    Update,
    Down,
    Destroy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NodeEvent {
    Up,
    Online,
    Offline,
    Down,
    IdentityCollision,
}

/// An authenticated node-to-node application message. The sender may be any
/// ZeroTier node that can reach this node. Applications enforce their own policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserMessage<'a> {
    pub origin: NodeId,
    pub type_id: u64,
    pub payload: &'a [u8],
}

/// A remote trace and its authenticated sender. The payload is untrusted
/// dictionary data without its wire terminator. The host decides whether to parse it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RemoteTrace<'a> {
    pub origin: NodeId,
    pub payload: &'a [u8],
}

#[derive(Clone, Copy, Debug)]
pub struct WirePacket<'a> {
    /// Native socket identifier, with -1 selecting an available socket.
    pub socket: i64,
    pub remote: SocketAddr,
    pub ttl: u32,
    pub payload: &'a [u8],
}

/// Address family requested by the native engine for a physical path hint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathFamily {
    Any,
    Ipv4,
    Ipv6,
}

impl PathFamily {
    pub fn accepts(self, address: SocketAddr) -> bool {
        match self {
            Self::Any => true,
            Self::Ipv4 => address.is_ipv4(),
            Self::Ipv6 => address.is_ipv6(),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct EthernetFrame<'a> {
    pub source: [u8; 6],
    pub destination: [u8; 6],
    pub ether_type: u16,
    /// The native frame's VLAN identifier. Zero denotes an untagged frame.
    pub vlan_id: u16,
    pub payload: &'a [u8],
}

/// Synchronous callbacks on the node's owner thread. Borrowed bytes are valid
/// for the duration of the callback. Implementations using async I/O should
/// enqueue owned data and return immediately.
pub trait Host {
    fn send_wire(&mut self, packet: WirePacket<'_>) -> io::Result<()>;
    fn deliver_frame(&mut self, network: u64, frame: EthernetFrame<'_>);
    fn configure_port(&mut self, operation: PortOperation, config: NetworkConfig)
    -> io::Result<()>;

    fn on_event(&mut self, _event: NodeEvent) {}

    fn on_user_message(&mut self, _message: UserMessage<'_>) {}

    /// Receive a diagnostic from the local native core in a trace-enabled build.
    fn on_trace(&mut self, _message: &CStr) {}

    fn on_remote_trace(&mut self, _trace: RemoteTrace<'_>) {}

    /// Decide whether the core may learn or probe a physical path.
    fn allow_path(&mut self, _peer: Option<NodeId>, _socket: i64, _remote: SocketAddr) -> bool {
        true
    }

    /// Return a known physical endpoint without blocking the node thread.
    fn path_hint(&mut self, _peer: NodeId, _family: PathFamily) -> Option<SocketAddr> {
        None
    }

    /// Resolve a socket identifier to the physical interface and UDP port.
    fn socket_info(&mut self, _socket: u64) -> Option<SocketInfo> {
        None
    }
}

pub(crate) struct Detached;

impl Host for Detached {
    fn send_wire(&mut self, _: WirePacket<'_>) -> io::Result<()> {
        Err(io::ErrorKind::NotConnected.into())
    }

    fn deliver_frame(&mut self, _: u64, _: EthernetFrame<'_>) {}

    fn configure_port(&mut self, _: PortOperation, _: NetworkConfig) -> io::Result<()> {
        Err(io::ErrorKind::NotConnected.into())
    }
}
