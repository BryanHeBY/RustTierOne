//! Owned peer and network snapshots copied from native status queries and callbacks.

use std::ffi::{CStr, c_char};
use std::fmt;
use std::net::{IpAddr, SocketAddr};

use rusttier_sys as ffi;

use crate::{BondDetails, BondPathMetrics, BondPolicy, NodeId, net};

use super::decode_mac;

/// The role that the native topology assigns to a peer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerRole {
    /// An ordinary node.
    Leaf,
    /// A root in an additional Moon world.
    Moon,
    /// A root in the current Planet world.
    Planet,
    /// A role code that this SDK does not recognize.
    Unknown(u32),
}

/// A controller-certified address for a peer on a locally authorized network.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PeerNetworkIp {
    /// The address owned by the peer.
    pub address: IpAddr,
    /// The network that issued the address credential.
    pub network_id: u64,
}

/// An owned snapshot of a peer and its known physical paths.
#[derive(Clone, Debug, PartialEq)]
pub struct PeerInfo {
    /// The peer's 40-bit ZeroTier address.
    pub id: NodeId,
    /// The peer's reported major, minor, and revision numbers, when known.
    pub version: Option<(u32, u32, u32)>,
    /// Measured peer latency in milliseconds, when available.
    pub latency_ms: Option<u32>,
    /// The peer's role in the node's topology.
    pub role: PeerRole,
    /// Whether the peer currently has a bond.
    pub bonded: bool,
    /// The bond's standard policy, when present and recognized.
    pub bond_policy: Option<BondPolicy>,
    /// Resolved bond settings, when the snapshot includes them.
    pub bond_details: Option<BondDetails>,
    /// Number of paths the bond considers alive.
    pub alive_links: u8,
    /// Total number of links reported for the bond.
    pub total_links: u8,
    /// Physical paths currently known for the peer.
    pub paths: Vec<PeerPath>,
}

/// A physical path to a peer, including its local socket and bond status.
#[derive(Clone, Debug, PartialEq)]
pub struct PeerPath {
    /// The peer's underlay socket address.
    pub remote: SocketAddr,
    /// The last send time in Unix milliseconds. Zero means no send was recorded.
    pub last_send: u64,
    /// The last receive time in Unix milliseconds. Zero means no receive was recorded.
    pub last_receive: u64,
    /// The local underlay socket's identifier, as supplied by the host.
    pub local_socket: u64,
    /// The local UDP port reported for the path.
    pub local_port: u16,
    /// The configured trusted path ID, or zero for a normal path.
    pub trusted_path_id: u64,
    /// Whether the core considers this path preferred.
    pub preferred: bool,
    /// Whether the path has aged out.
    pub expired: bool,
    /// The local physical interface name, when reported.
    pub interface: String,
    /// Whether this path participates in a bond.
    pub bonded: bool,
    /// Whether the path is eligible for bond selection.
    pub eligible: bool,
    /// Per-path quality data, when the peer is bonded.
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
                role => PeerRole::Unknown(u32::from_ne_bytes(role.to_ne_bytes())),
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

/// The native configuration and authorization state of a virtual network.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetworkStatus {
    /// The node is waiting for controller configuration.
    RequestingConfiguration,
    /// The controller authorized the member and the port is usable.
    Ok,
    /// The controller denied access to the network.
    AccessDenied,
    /// The controller reported that the network does not exist.
    NotFound,
    /// The host failed to configure the virtual port.
    PortError,
    /// The configuration requires a newer client.
    ClientTooOld,
    /// The member must complete its configured authentication flow.
    AuthenticationRequired,
    /// A status code that this SDK does not recognize.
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
            value => Self::Unknown(u32::from_ne_bytes(value.to_ne_bytes())),
        }
    }
}

/// An IPv4 or IPv6 address with a CIDR prefix length.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AddressPrefix {
    /// The address, which may include host bits in an interface assignment.
    pub address: IpAddr,
    /// Number of leading network bits, up to 32 for IPv4 or 128 for IPv6.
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

/// A route suggested by a network controller.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagedRoute {
    /// The destination prefix.
    pub target: AddressPrefix,
    /// The next hop. None denotes an on-link route.
    pub via: Option<IpAddr>,
    /// The native route flags supplied by the controller.
    pub flags: u16,
    /// The route metric supplied by the controller.
    pub metric: u16,
}

/// DNS search domain and servers suggested by a network controller.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagedDns {
    /// The domain to resolve using the configured DNS servers.
    pub domain: String,
    /// Addresses of the network's DNS servers.
    pub servers: Vec<IpAddr>,
}

impl ManagedDns {
    /// Select a valid routing suffix and unique usable nameservers for host split DNS.
    pub fn normalized_split_dns(&self) -> Option<Self> {
        let domain = self.domain.strip_suffix('.').unwrap_or(&self.domain);
        if domain.len() > 253
            || !domain.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            })
        {
            return None;
        }
        let mut servers = Vec::new();
        for &address in &self.servers {
            if !address.is_unspecified()
                && !address.is_loopback()
                && !address.is_multicast()
                && !matches!(address, IpAddr::V4(ip) if ip.is_broadcast())
                && !servers.contains(&address)
            {
                servers.push(address);
            }
        }
        (!servers.is_empty()).then(|| Self {
            domain: domain.to_ascii_lowercase(),
            servers,
        })
    }
}

/// A multicast group subscribed by this node on a virtual network.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MulticastSubscription {
    /// The multicast Ethernet address.
    pub mac: [u8; 6],
    /// Additional distinguishing information, usually zero except for IPv4 ARP groups.
    pub adi: u32,
}

impl MulticastSubscription {
    /// The ARP or neighbor-discovery group for a local unicast address.
    pub fn address_resolution(address: IpAddr) -> Self {
        let (mac, adi) = crate::ip::resolution_group(address);
        Self { mac, adi }
    }

    /// The Ethernet group corresponding to an IP multicast address.
    pub fn ip_multicast(address: IpAddr) -> Option<Self> {
        crate::ip::multicast_mac(address).map(|mac| Self { mac, adi: 0 })
    }
}

/// Authentication data supplied by the network controller.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkSso {
    /// The controller's SSO protocol version.
    pub version: u64,
    /// Milliseconds since the Unix epoch. Zero means no expiration was supplied.
    pub expires_at_ms: u64,
    /// OpenID Connect parameters for SSO version 1.
    pub oidc: Option<OidcChallenge>,
}

/// OpenID Connect parameters for the authorization-code flow (SSO version 1).
#[derive(Clone, Eq, PartialEq)]
pub struct OidcChallenge {
    /// The identity provider's issuer URL.
    pub issuer_url: String,
    /// The ZeroTier authorization service URL used for this network.
    pub authorization_service_url: String,
    /// The registered OpenID Connect client ID.
    pub client_id: String,
    /// The provider identifier supplied by the controller.
    pub provider: String,
    /// A challenge to correlate the resulting identity token with this request.
    pub nonce: String,
    /// The controller-provided state associated with the authorization request.
    pub state: String,
}

impl fmt::Debug for OidcChallenge {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OidcChallenge")
            .finish_non_exhaustive()
    }
}

/// An owned snapshot of a virtual network's controller configuration and local port state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkConfig {
    /// The 64-bit virtual network identifier.
    pub id: u64,
    /// The local member's virtual Ethernet address.
    pub mac: [u8; 6],
    /// The controller-supplied network display name.
    pub name: String,
    /// The current configuration and authorization state.
    pub status: NetworkStatus,
    /// Whether the controller advertises the network as public.
    pub public: bool,
    /// The virtual network MTU in bytes.
    pub mtu: u32,
    /// Whether the controller requests DHCP support on the host port.
    pub dhcp: bool,
    /// Whether the controller permits the member to bridge Ethernet traffic.
    pub bridge: bool,
    /// Whether the network enables Ethernet broadcast.
    pub broadcast_enabled: bool,
    /// The last host port error reported by the native engine.
    pub port_error: i32,
    /// The controller's network configuration revision.
    pub revision: u64,
    /// The controller-assigned interface addresses and prefix lengths.
    pub assigned_addresses: Vec<AddressPrefix>,
    /// Controller-managed routes available to the host.
    pub routes: Vec<ManagedRoute>,
    /// The node's local multicast subscriptions reported by the native snapshot.
    pub multicast_subscriptions: Vec<MulticastSubscription>,
    /// Controller-managed DNS settings available to the host.
    pub dns: ManagedDns,
    /// The browser authentication URL, if supplied.
    pub authentication_url: String,
    /// Authentication data for networks with SSO enabled.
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
