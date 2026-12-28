//! Select eligible underlay addresses and enforce physical and per-peer path policy.

use std::collections::{BTreeMap, BTreeSet};
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::fs;
use std::io;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::net::Ipv6Addr;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::sync::RwLock;
use std::sync::atomic::{AtomicUsize, Ordering};

use getifaddrs::InterfaceFlags;
use ipnet::IpNet;
use rusttier::{AddressScope, NodeId, PathFamily, address_scope};
use tokio::sync::watch;

use super::Binding;
#[cfg(any(target_os = "linux", target_os = "android"))]
use super::topology::{AddressFamilyKey, RoutingTopology, is_cellular_interface};
use crate::tap::TapStates;

const MOBILE_EXCLUDED_PREFIXES: &[&str] = &[
    "dummy", "p2p", "iwlan", "epdg", "r_rmnet", "ip_vti", "ip6_vti", "sit", "ip6tnl",
];

pub struct PeerPaths {
    blocked: Vec<IpNet>,
    hints: Vec<SocketAddr>,
    next: AtomicUsize,
}

impl PartialEq for PeerPaths {
    fn eq(&self, other: &Self) -> bool {
        self.blocked == other.blocked && self.hints == other.hints
    }
}

impl Eq for PeerPaths {}

impl PeerPaths {
    pub fn new(blocked: Vec<IpNet>, hints: Vec<SocketAddr>) -> Self {
        Self {
            blocked,
            hints,
            next: AtomicUsize::new(0),
        }
    }
}

#[derive(Default, PartialEq, Eq)]
pub struct UnderlayPolicy {
    bind: Vec<IpAddr>,
    interfaces: Vec<String>,
    blocked: Vec<IpNet>,
    peers: BTreeMap<u64, PeerPaths>,
}

impl UnderlayPolicy {
    pub fn new(
        bind: Vec<IpAddr>,
        interfaces: Vec<String>,
        blocked: Vec<IpNet>,
        peers: BTreeMap<u64, PeerPaths>,
    ) -> Self {
        Self {
            bind,
            interfaces,
            blocked,
            peers,
        }
    }

    pub(super) fn allows_address(&self, address: IpAddr) -> bool {
        !self.blocked.iter().any(|prefix| prefix.contains(&address))
    }

    pub(super) fn allows_relay(&self, remote: SocketAddr, binding: Option<&Binding>) -> bool {
        self.allows_address(remote.ip())
            && match binding {
                Some(binding) => self.retains_binding(binding),
                // Loopback relays use the kernel's local route without an explicit bind.
                None => !self.blocks_interface("lo"),
            }
    }

    pub(super) fn retains_binding(&self, binding: &Binding) -> bool {
        self.allows_binding(&binding.name, binding.address, true)
    }

    pub(super) fn allows_peer(&self, node: Option<NodeId>, address: IpAddr) -> bool {
        self.allows_peer_id(node.map(NodeId::as_u64), address)
    }

    fn allows_peer_id(&self, node: Option<u64>, address: IpAddr) -> bool {
        self.allows_address(address)
            && node
                .and_then(|id| self.peers.get(&id))
                .is_none_or(|peer| !peer.blocked.iter().any(|prefix| prefix.contains(&address)))
    }

    pub(super) fn path_hint(&self, node: NodeId, family: PathFamily) -> Option<SocketAddr> {
        let peer = self.peers.get(&node.as_u64())?;
        if peer.hints.is_empty() {
            return None;
        }
        let next = peer.next.fetch_add(1, Ordering::Relaxed) % peer.hints.len();
        peer.hints
            .iter()
            .cycle()
            .skip(next)
            .take(peer.hints.len())
            .copied()
            .find(|hint| family.accepts(*hint) && self.allows_peer(Some(node), hint.ip()))
    }

    fn allows_binding(&self, name: &str, ip: IpAddr, automatic: bool) -> bool {
        if self.blocks_interface(name) || !self.allows_address(ip) || name.starts_with("zt") {
            return false;
        }
        if crate::config::mobile_underlay_enabled()
            && MOBILE_EXCLUDED_PREFIXES
                .iter()
                .any(|prefix| name.starts_with(prefix))
        {
            return false;
        }
        if self.bind.contains(&ip) {
            return true;
        }
        let eligible = self.bind.is_empty()
            || self
                .bind
                .iter()
                .any(|bind| bind.is_unspecified() && bind.is_ipv4() == ip.is_ipv4());
        eligible
            && automatic
            && !["lo", "tun", "tap"]
                .iter()
                .any(|prefix| name.starts_with(prefix))
            && matches!(
                address_scope(ip),
                AddressScope::Global
                    | AddressScope::Private
                    | AddressScope::PseudoPrivate
                    | AddressScope::Shared
            )
    }

    fn blocks_interface(&self, name: &str) -> bool {
        self.interfaces
            .iter()
            .any(|prefix| !prefix.is_empty() && name.starts_with(prefix))
    }
}

#[derive(Clone)]
pub(crate) struct Underlay {
    policy: Arc<watch::Sender<UnderlayPolicy>>,
    interface_events: Arc<watch::Sender<()>>,
    #[cfg(all(feature = "moon-endpoints", feature = "peer-speed-test"))]
    pub(super) moon_udp_events: watch::Sender<()>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    topology: Arc<RwLock<Option<RoutingTopology>>>,
    taps: TapStates,
}

impl Underlay {
    pub fn new(policy: UnderlayPolicy, taps: TapStates) -> Self {
        Self {
            policy: Arc::new(watch::Sender::new(policy)),
            interface_events: Arc::new(watch::Sender::new(())),
            #[cfg(all(feature = "moon-endpoints", feature = "peer-speed-test"))]
            moon_udp_events: watch::Sender::new(()),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            topology: Arc::new(RwLock::new(None)),
            taps,
        }
    }

    pub fn policy(&self) -> watch::Ref<'_, UnderlayPolicy> {
        self.policy.borrow()
    }

    pub fn update(&self, policy: UnderlayPolicy) {
        if self.policy.send_if_modified(|previous| {
            if *previous == policy {
                return false;
            }
            *previous = policy;
            true
        }) {
            self.moon_udp_changed();
        }
    }

    pub fn subscribe(&self) -> watch::Receiver<UnderlayPolicy> {
        self.policy.subscribe()
    }

    #[cfg(feature = "moon-endpoints")]
    pub(crate) fn subscribe_interfaces(&self) -> watch::Receiver<()> {
        self.interface_events.subscribe()
    }

    pub(super) fn interfaces_changed(&self) {
        self.interface_events.send_replace(());
        self.moon_udp_changed();
    }

    pub(super) fn moon_udp_changed(&self) {
        #[cfg(all(feature = "moon-endpoints", feature = "peer-speed-test"))]
        self.moon_udp_events.send_replace(());
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(super) fn ignored_route_tables(&self) -> BTreeSet<u32> {
        let table = self.taps.route_table();
        if table.is_main() {
            BTreeSet::new()
        } else {
            BTreeSet::from([u32::from(table.raw())])
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(super) fn ignored_route_ifaces(&self) -> BTreeSet<u32> {
        self.taps.interface_indices()
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(super) fn update_topology(&self, next: RoutingTopology) -> bool {
        let changed = {
            let mut slot = self.topology.write().unwrap();
            if slot.as_ref() == Some(&next) {
                false
            } else {
                *slot = Some(next);
                true
            }
        };
        if changed {
            self.interfaces_changed();
        }
        changed
    }

    pub(super) fn is_preferred_binding(&self, binding: &Binding) -> bool {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            if let Some(topology) = self.topology.read().unwrap().as_ref() {
                let family = AddressFamilyKey::from_is_ipv4(binding.address.is_ipv4());
                if topology.preferred_ifaces(family).is_some() {
                    return topology.is_preferred(family, binding.index);
                }
            }
        }
        let _ = binding;
        true
    }

    pub(super) fn allows_active_binding(&self, binding: &Binding, remote: SocketAddr) -> bool {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if crate::config::mobile_underlay_enabled()
            && !is_local_or_same_subnet(binding, remote.ip())
            && let Some(topology) = self.topology.read().unwrap().as_ref()
        {
            let family = AddressFamilyKey::from_is_ipv4(remote.is_ipv4());
            if topology.preferred_ifaces(family).is_some() {
                return topology.is_preferred(family, binding.index);
            }
        }
        let _ = (binding, remote);
        true
    }

    pub(super) async fn wait_for_tcp_binding_loss(
        &self,
        binding: Option<&Binding>,
        remote: SocketAddr,
    ) {
        let Some(binding) = binding else {
            return std::future::pending().await;
        };
        let mut events = self.interface_events.subscribe();
        loop {
            if self
                .bindings()
                .is_ok_and(|bindings| !bindings.contains(binding))
                || !self.allows_active_binding(binding, remote)
            {
                return;
            }
            if events.changed().await.is_err() {
                return;
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn allows_mobile_topology(&self, name: &str, index: u32, ip: IpAddr) -> bool {
        if !crate::config::mobile_underlay_enabled() || !is_cellular_interface(name) {
            return true;
        }
        let topology = self.topology.read().unwrap();
        let Some(topology) = topology.as_ref() else {
            return true;
        };
        let family = AddressFamilyKey::from_is_ipv4(ip.is_ipv4());
        if !topology.has_default_route(family, index) {
            return false;
        }
        if topology.has_policy_default_table() && topology.preferred_ifaces(family).is_some() {
            return topology.is_preferred(family, index);
        }
        true
    }

    pub(super) fn allows_peer(&self, node: Option<NodeId>, address: IpAddr) -> bool {
        self.allows_peer_id(node.map(NodeId::as_u64), address)
    }

    pub(super) fn allows_peer_id(&self, node: Option<u64>, address: IpAddr) -> bool {
        // Physical paths must not recurse through any of this node's TAPs.
        !self.taps.contains_address(address) && self.policy().allows_peer_id(node, address)
    }

    pub(crate) fn bindings(&self) -> io::Result<BTreeSet<Binding>> {
        let interfaces = getifaddrs::getifaddrs()?;
        // getifaddrs exposes link flags, not IPv6 address flags. Read these
        // after taking the address snapshot so new entries have flags too.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let ipv6_flags = fs::read_to_string("/proc/net/if_inet6")
            .ok()
            .map(|table| ipv6_address_flags(&table));
        let policy = self.policy();
        Ok(interfaces
            .filter_map(|interface| {
                let ip = interface.address.ip_addr()?;
                #[cfg(any(target_os = "linux", target_os = "android"))]
                let name = interface.name.split(':').next()?;
                #[cfg(target_os = "macos")]
                let name = interface.name.as_str();
                #[cfg(windows)]
                let name = if interface.description.is_empty() {
                    &interface.name
                } else {
                    &interface.description
                };
                let index = interface
                    .index
                    .or_else(|| getifaddrs::if_nametoindex(name).ok())?;
                #[cfg(any(target_os = "linux", target_os = "android"))]
                let flags = match (ip, &ipv6_flags) {
                    (IpAddr::V6(ip), Some(flags)) => *flags.get(&(index, ip))?,
                    _ => 0,
                };
                #[cfg(any(target_os = "linux", target_os = "android"))]
                let (ready, automatic) = (
                    flags & (libc::IFA_F_TENTATIVE | libc::IFA_F_DADFAILED) == 0,
                    flags & libc::IFA_F_TEMPORARY == 0,
                );
                #[cfg(windows)]
                let (ready, automatic) = {
                    let (bindable, automatic) =
                        rusttier_windows::socket::unicast_source_state(index, ip).ok()?;
                    let name = name.to_ascii_lowercase();
                    if ["zerotier", "rusttier", "wintun"]
                        .iter()
                        .any(|prefix| name.starts_with(prefix))
                    {
                        return None;
                    }
                    (
                        bindable && interface.flags.contains(InterfaceFlags::RUNNING),
                        automatic && interface.flags.contains(InterfaceFlags::BROADCAST),
                    )
                };
                #[cfg(target_os = "macos")]
                let (ready, automatic) = (
                    !rusttier::is_overlay_interface(name)
                        && interface.flags.contains(InterfaceFlags::RUNNING),
                    interface.flags.contains(InterfaceFlags::BROADCAST),
                );
                if !interface
                    .flags
                    .contains(InterfaceFlags::UP | InterfaceFlags::RUNNING)
                    || !ready
                    || self.taps.contains_interface(index)
                    || !policy.allows_binding(name, ip, automatic)
                {
                    return None;
                }
                #[cfg(any(target_os = "linux", target_os = "android"))]
                if !self.allows_mobile_topology(name, index, ip) {
                    return None;
                }
                Some(Binding {
                    index,
                    name: name.to_owned(),
                    address: ip,
                })
            })
            .collect())
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn is_local_or_same_subnet(binding: &Binding, remote: IpAddr) -> bool {
    let link_local = match remote {
        IpAddr::V4(ip) => ip.is_link_local(),
        IpAddr::V6(ip) => ip.segments()[0] & 0xffc0 == 0xfe80,
    };
    if remote.is_loopback() || link_local {
        return true;
    }
    if let Ok(addresses) = rusttier_linux::interface_addresses(binding.index, &binding.name) {
        return addresses.iter().any(|net| net.contains(&remote));
    }
    false
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn ipv6_address_flags(table: &str) -> BTreeMap<(u32, Ipv6Addr), u32> {
    table
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let ip = Ipv6Addr::from_bits(u128::from_str_radix(fields.next()?, 16).ok()?);
            let index = u32::from_str_radix(fields.next()?, 16).ok()?;
            let flags = u32::from_str_radix(fields.nth(2)?, 16).ok()?;
            Some(((index, ip), flags))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mobile_policy_filters_auxiliary_interfaces_and_keeps_clat() {
        let policy = UnderlayPolicy::default();
        let clat_ip: IpAddr = "192.0.0.4".parse().unwrap();
        assert!(policy.allows_binding("v4-rmnet_data0", clat_ip, true));
        assert!(policy.allows_binding("wlan0", "192.168.1.2".parse().unwrap(), true));

        let mobile = crate::config::mobile_underlay_enabled();
        for iface in ["dummy0", "p2p0", "iwlan0", "epdg0", "r_rmnet_data0"] {
            assert_eq!(
                policy.allows_binding(iface, "198.51.100.2".parse().unwrap(), true),
                !mobile,
                "iface={iface}, mobile={mobile}"
            );
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn mobile_topology_filters_cellular_and_evicts_stale_tcp_bindings() {
        use netlink_packet_route::AddressFamily;
        use netlink_packet_route::route::{RouteAttribute, RouteMessage, RouteType};
        use netlink_packet_route::rule::{RuleAction, RuleAttribute, RuleMessage};

        let default_route = |family, table: u32, oif: u32| {
            let mut msg = RouteMessage::default();
            msg.header.address_family = family;
            msg.header.kind = RouteType::Unicast;
            msg.header.destination_prefix_length = 0;
            msg.attributes.push(RouteAttribute::Table(table));
            msg.attributes.push(RouteAttribute::Oif(oif));
            msg
        };
        let default_rule = |family, table: u32| {
            let mut msg = RuleMessage::default();
            msg.header.family = family;
            msg.header.action = RuleAction::ToTable;
            msg.attributes.push(RuleAttribute::Priority(22000));
            msg.attributes.push(RuleAttribute::Table(table));
            msg
        };
        let routes = vec![
            default_route(AddressFamily::Inet, 1020, 10),
            default_route(AddressFamily::Inet6, 1020, 10),
            default_route(AddressFamily::Inet, 1008, 12),
            default_route(AddressFamily::Inet6, 1008, 11),
            default_route(AddressFamily::Inet6, 1012, 13),
        ];
        let wifi_rules = vec![
            default_rule(AddressFamily::Inet, 1020),
            default_rule(AddressFamily::Inet6, 1020),
        ];
        let underlay = Underlay::new(UnderlayPolicy::default(), TapStates::default());
        let wifi = super::super::topology::analyze_routing(
            &routes,
            &wifi_rules,
            &BTreeSet::new(),
            &BTreeSet::new(),
        );
        assert!(underlay.update_topology(wifi));
        assert!(
            !underlay.update_topology(super::super::topology::analyze_routing(
                &routes,
                &wifi_rules,
                &BTreeSet::new(),
                &BTreeSet::new(),
            ))
        );

        let wifi_binding = Binding {
            index: 10,
            name: "wlan0".into(),
            address: "198.51.100.2".parse().unwrap(),
        };
        let cell_binding = Binding {
            index: 11,
            name: "rmnet_data0".into(),
            address: "2001:db8::2".parse().unwrap(),
        };
        assert!(underlay.is_preferred_binding(&wifi_binding));
        assert!(!underlay.is_preferred_binding(&cell_binding));
        let public_remote: SocketAddr = "203.0.113.10:9993".parse().unwrap();
        let loopback_remote: SocketAddr = "127.0.0.1:9993".parse().unwrap();
        assert!(underlay.allows_active_binding(&wifi_binding, public_remote));

        let mobile = crate::config::mobile_underlay_enabled();
        assert_eq!(
            underlay.allows_mobile_topology("rmnet_data0", 11, "2001:db8::2".parse().unwrap()),
            !mobile
        );
        assert_eq!(
            underlay.allows_mobile_topology("rmnet_data1", 13, "2001:db8:1::2".parse().unwrap()),
            !mobile
        );
        assert!(underlay.allows_mobile_topology("wlan0", 10, "198.51.100.2".parse().unwrap()));

        let cell_rules = vec![
            default_rule(AddressFamily::Inet, 1008),
            default_rule(AddressFamily::Inet6, 1008),
        ];
        let cell = super::super::topology::analyze_routing(
            &routes,
            &cell_rules,
            &BTreeSet::new(),
            &BTreeSet::new(),
        );
        assert!(underlay.update_topology(cell));
        assert!(!underlay.is_preferred_binding(&wifi_binding));
        assert!(underlay.is_preferred_binding(&cell_binding));
        assert!(underlay.allows_mobile_topology("rmnet_data0", 11, "2001:db8::2".parse().unwrap()));
        assert!(underlay.allows_mobile_topology(
            "v4-rmnet_data0",
            12,
            "192.0.0.4".parse().unwrap()
        ));
        assert_eq!(
            underlay.allows_mobile_topology("rmnet_data1", 13, "2001:db8:1::2".parse().unwrap()),
            !mobile
        );
        assert_eq!(
            underlay.allows_active_binding(&wifi_binding, public_remote),
            !mobile
        );
        assert!(underlay.allows_active_binding(&wifi_binding, loopback_remote));
    }
}
