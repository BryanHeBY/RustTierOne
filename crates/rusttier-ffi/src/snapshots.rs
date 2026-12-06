//! Own ABI snapshots and present immutable C views with stable backing storage.

use std::collections::BTreeMap;

use rusttier::{
    AddressPrefix, MulticastSubscription, NetworkConfig, NetworkStatus, NodeStatus, PeerInfo,
    PeerNetworkIp, PeerRole,
};

use crate::types::{RtBytes, RtEndpoint, array_ptr};

#[repr(C)]
pub struct RtNodeStatus {
    address: u64,
    online: u32,
    public_identity: RtBytes,
}

pub struct RtStatusSnapshot {
    view: RtNodeStatus,
    _status: NodeStatus,
}

impl RtStatusSnapshot {
    pub(crate) fn new(status: NodeStatus) -> Self {
        Self {
            view: RtNodeStatus {
                address: status.id.as_u64(),
                online: status.online.into(),
                public_identity: RtBytes::view(status.public_identity.as_bytes()),
            },
            _status: status,
        }
    }
}

#[repr(C)]
pub struct RtPrefix {
    pub(crate) address: RtEndpoint,
    pub(crate) prefix_length: u8,
}

impl From<AddressPrefix> for RtPrefix {
    fn from(prefix: AddressPrefix) -> Self {
        Self {
            address: prefix.address.into(),
            prefix_length: prefix.prefix_len,
        }
    }
}

#[repr(C)]
pub struct RtRoute {
    target: RtPrefix,
    via: RtEndpoint,
    flags: u16,
    metric: u16,
}

#[repr(C)]
pub struct RtMulticastGroup {
    mac: [u8; 6],
    adi: u32,
}

impl From<MulticastSubscription> for RtMulticastGroup {
    fn from(group: MulticastSubscription) -> Self {
        Self {
            mac: group.mac,
            adi: group.adi,
        }
    }
}

#[repr(C)]
pub struct RtOidcChallenge {
    issuer_url: RtBytes,
    authorization_service_url: RtBytes,
    client_id: RtBytes,
    provider: RtBytes,
    nonce: RtBytes,
    state: RtBytes,
}

#[repr(C)]
pub struct RtNetworkInfo {
    id: u64,
    revision: u64,
    mac: [u8; 6],
    status: u32,
    mtu: u32,
    flags: u32,
    port_error: i32,
    name: RtBytes,
    authentication_url: RtBytes,
    addresses: *const RtPrefix,
    address_count: usize,
    routes: *const RtRoute,
    route_count: usize,
    multicast_groups: *const RtMulticastGroup,
    multicast_group_count: usize,
    dns_domain: RtBytes,
    dns_servers: *const RtEndpoint,
    dns_server_count: usize,
    sso_version: u64,
    sso_expires_at_ms: u64,
    oidc: *const RtOidcChallenge,
}

pub struct RtNetworkSnapshot {
    view: RtNetworkInfo,
    _config: NetworkConfig,
    _addresses: Vec<RtPrefix>,
    _routes: Vec<RtRoute>,
    _groups: Vec<RtMulticastGroup>,
    _dns_servers: Vec<RtEndpoint>,
    _oidc: Option<Box<RtOidcChallenge>>,
}

impl RtNetworkSnapshot {
    pub(crate) fn new(config: NetworkConfig) -> Self {
        let addresses: Vec<_> = config
            .assigned_addresses
            .iter()
            .copied()
            .map(RtPrefix::from)
            .collect();
        let routes: Vec<_> = config
            .routes
            .iter()
            .map(|route| RtRoute {
                target: route.target.into(),
                via: route.via.map(RtEndpoint::from).unwrap_or_default(),
                flags: route.flags,
                metric: route.metric,
            })
            .collect();
        let groups: Vec<_> = config
            .multicast_subscriptions
            .iter()
            .copied()
            .map(RtMulticastGroup::from)
            .collect();
        let dns_servers: Vec<_> = config
            .dns
            .servers
            .iter()
            .copied()
            .map(RtEndpoint::from)
            .collect();
        let oidc = config
            .sso
            .as_ref()
            .and_then(|sso| sso.oidc.as_ref())
            .map(|challenge| {
                Box::new(RtOidcChallenge {
                    issuer_url: RtBytes::view(challenge.issuer_url.as_bytes()),
                    authorization_service_url: RtBytes::view(
                        challenge.authorization_service_url.as_bytes(),
                    ),
                    client_id: RtBytes::view(challenge.client_id.as_bytes()),
                    provider: RtBytes::view(challenge.provider.as_bytes()),
                    nonce: RtBytes::view(challenge.nonce.as_bytes()),
                    state: RtBytes::view(challenge.state.as_bytes()),
                })
            });
        let (sso_version, sso_expires_at_ms) = config
            .sso
            .as_ref()
            .map_or((0, 0), |sso| (sso.version, sso.expires_at_ms));
        let status = match config.status {
            NetworkStatus::RequestingConfiguration => 0,
            NetworkStatus::Ok => 1,
            NetworkStatus::AccessDenied => 2,
            NetworkStatus::NotFound => 3,
            NetworkStatus::PortError => 4,
            NetworkStatus::ClientTooOld => 5,
            NetworkStatus::AuthenticationRequired => 6,
            NetworkStatus::Unknown(_) => u32::MAX,
        };
        let flags = u32::from(config.public)
            | (u32::from(config.dhcp) << 1)
            | (u32::from(config.bridge) << 2)
            | (u32::from(config.broadcast_enabled) << 3)
            | (u32::from(config.sso.is_some()) << 4);
        Self {
            view: RtNetworkInfo {
                id: config.id,
                revision: config.revision,
                mac: config.mac,
                status,
                mtu: config.mtu,
                flags,
                port_error: config.port_error,
                name: RtBytes::view(config.name.as_bytes()),
                authentication_url: RtBytes::view(config.authentication_url.as_bytes()),
                addresses: array_ptr(&addresses),
                address_count: addresses.len(),
                routes: array_ptr(&routes),
                route_count: routes.len(),
                multicast_groups: array_ptr(&groups),
                multicast_group_count: groups.len(),
                dns_domain: RtBytes::view(config.dns.domain.as_bytes()),
                dns_servers: array_ptr(&dns_servers),
                dns_server_count: dns_servers.len(),
                sso_version,
                sso_expires_at_ms,
                oidc: oidc.as_deref().map_or(std::ptr::null(), std::ptr::from_ref),
            },
            _config: config,
            _addresses: addresses,
            _routes: routes,
            _groups: groups,
            _dns_servers: dns_servers,
            _oidc: oidc,
        }
    }

    pub(crate) fn view(&self) -> &RtNetworkInfo {
        &self.view
    }
}

pub struct RtNetworkList(pub(crate) Vec<RtNetworkSnapshot>);

#[repr(C)]
pub struct RtPeerPath {
    remote: RtEndpoint,
    socket_id: u64,
    last_send_ms: u64,
    last_receive_ms: u64,
    local_port: u16,
    flags: u32,
}

#[repr(C)]
pub struct RtPeerInfo {
    address: u64,
    role: u32,
    latency_ms: i64,
    version_major: u32,
    version_minor: u32,
    version_patch: u32,
    version_known: u32,
    paths: *const RtPeerPath,
    path_count: usize,
}

pub(crate) struct PeerSnapshot {
    view: RtPeerInfo,
    _paths: Vec<RtPeerPath>,
}

impl PeerSnapshot {
    pub(crate) fn new(peer: PeerInfo) -> Self {
        let paths: Vec<_> = peer
            .paths
            .into_iter()
            .map(|path| RtPeerPath {
                remote: path.remote.into(),
                socket_id: path.local_socket,
                last_send_ms: path.last_send,
                last_receive_ms: path.last_receive,
                local_port: path.local_port,
                flags: u32::from(path.preferred) | (u32::from(path.expired) << 1),
            })
            .collect();
        let (major, minor, patch) = peer.version.unwrap_or_default();
        Self {
            view: RtPeerInfo {
                address: peer.id.as_u64(),
                role: match peer.role {
                    PeerRole::Leaf => 0,
                    PeerRole::Moon => 1,
                    PeerRole::Planet => 2,
                    PeerRole::Unknown(_) => u32::MAX,
                },
                latency_ms: peer.latency_ms.map_or(-1, i64::from),
                version_major: major,
                version_minor: minor,
                version_patch: patch,
                version_known: peer.version.is_some().into(),
                paths: array_ptr(&paths),
                path_count: paths.len(),
            },
            _paths: paths,
        }
    }
}

pub struct RtPeerList(pub(crate) Vec<PeerSnapshot>);

#[repr(C)]
pub struct RtPeerNetworkIp {
    peer: u64,
    network: u64,
    address: RtEndpoint,
}

pub struct RtPeerNetworkIpList(Vec<RtPeerNetworkIp>);

impl From<BTreeMap<u64, Vec<PeerNetworkIp>>> for RtPeerNetworkIpList {
    fn from(addresses: BTreeMap<u64, Vec<PeerNetworkIp>>) -> Self {
        Self(
            addresses
                .into_iter()
                .flat_map(|(peer, ips)| {
                    ips.into_iter().map(move |ip| RtPeerNetworkIp {
                        peer,
                        network: ip.network_id,
                        address: ip.address.into(),
                    })
                })
                .collect(),
        )
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_StatusSnapshot_view(
    snapshot: *const RtStatusSnapshot,
) -> *const RtNodeStatus {
    // SAFETY: A non-null snapshot must be live until the caller frees it.
    unsafe { snapshot.as_ref() }.map_or(std::ptr::null(), |snapshot| &snapshot.view)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_NetworkSnapshot_view(
    snapshot: *const RtNetworkSnapshot,
) -> *const RtNetworkInfo {
    // SAFETY: A non-null snapshot must be live until the caller frees it.
    unsafe { snapshot.as_ref() }.map_or(std::ptr::null(), |snapshot| snapshot.view())
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_NetworkList_count(list: *const RtNetworkList) -> usize {
    // SAFETY: A non-null list must be live until the caller frees it.
    unsafe { list.as_ref() }.map_or(0, |list| list.0.len())
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_NetworkList_at(
    list: *const RtNetworkList,
    index: usize,
) -> *const RtNetworkInfo {
    // SAFETY: A non-null list must be live until the caller frees it.
    unsafe { list.as_ref() }
        .and_then(|list| list.0.get(index))
        .map_or(std::ptr::null(), |snapshot| snapshot.view())
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_PeerList_count(list: *const RtPeerList) -> usize {
    // SAFETY: A non-null list must be live until the caller frees it.
    unsafe { list.as_ref() }.map_or(0, |list| list.0.len())
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_PeerList_at(list: *const RtPeerList, index: usize) -> *const RtPeerInfo {
    // SAFETY: A non-null list must be live until the caller frees it.
    unsafe { list.as_ref() }
        .and_then(|list| list.0.get(index))
        .map_or(std::ptr::null(), |snapshot| &snapshot.view)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_PeerNetworkIpList_count(list: *const RtPeerNetworkIpList) -> usize {
    // SAFETY: A non-null list must be live until the caller frees it.
    unsafe { list.as_ref() }.map_or(0, |list| list.0.len())
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_PeerNetworkIpList_at(
    list: *const RtPeerNetworkIpList,
    index: usize,
) -> *const RtPeerNetworkIp {
    // SAFETY: A non-null list must be live until the caller frees it.
    unsafe { list.as_ref() }
        .and_then(|list| list.0.get(index))
        .map_or(std::ptr::null(), std::ptr::from_ref)
}

macro_rules! export_free {
    ($name:ident, $ty:ty) => {
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(snapshot: *mut $ty) {
            if !snapshot.is_null() {
                // SAFETY: The caller transfers the matching allocation exactly once.
                drop(unsafe { Box::from_raw(snapshot) });
            }
        }
    };
}

export_free!(RT_StatusSnapshot_free, RtStatusSnapshot);
export_free!(RT_NetworkSnapshot_free, RtNetworkSnapshot);
export_free!(RT_NetworkList_free, RtNetworkList);
export_free!(RT_PeerList_free, RtPeerList);
export_free!(RT_PeerNetworkIpList_free, RtPeerNetworkIpList);
