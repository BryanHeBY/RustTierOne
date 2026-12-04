//! Select managed addresses and routes for an authorized foreground IP tunnel.

use std::cmp::Reverse;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::{AddressPrefix, AddressScope, NetworkConfig, NetworkStatus, address_scope};
use ipnet::IpNet;

/// Addresses and non-default routes for a foreground tunnel with its own interface.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagedIpPlan {
    /// Maximum IP packet size specified by the controller.
    pub mtu: u16,
    /// Selected interface addresses and their prefixes.
    pub addresses: Vec<IpNet>,
    /// Routes ordered by longest prefix and lowest metric.
    pub routes: Vec<ManagedIpRoute>,
}

/// One explicit route from a managed foreground tunnel plan.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ManagedIpRoute {
    /// Destination subnet in either address family.
    pub target: IpNet,
    /// Remote overlay address that forwards packets for this destination.
    pub gateway: Option<IpAddr>,
    /// Route preference among routes of equal prefix length.
    pub metric: u32,
}

impl ManagedIpPlan {
    /// Select private addresses and routes from an authorized configuration.
    ///
    /// Setting `allow_global` admits globally scoped destinations. Default routes
    /// are excluded so the physical sockets can keep using their normal network.
    pub fn from_config(config: &NetworkConfig, allow_global: bool) -> Option<Self> {
        if config.status != NetworkStatus::Ok {
            return None;
        }
        let mut addresses = config
            .assigned_addresses
            .iter()
            .filter(|prefix| allowed(prefix.address, allow_global))
            .filter_map(|prefix| IpNet::new(prefix.address, prefix.prefix_len).ok())
            .collect::<Vec<_>>();
        if addresses.is_empty() {
            return None;
        }
        addresses.sort_unstable();
        addresses.dedup();
        let mut routes = config
            .routes
            .iter()
            .filter(|route| route.target.prefix_len != 0)
            .filter(|route| allowed(route.target.address, allow_global))
            .filter_map(|route| {
                let target = IpNet::new(route.target.address, route.target.prefix_len)
                    .ok()?
                    .trunc();
                if !addresses
                    .iter()
                    .any(|addr| addr.addr().is_ipv4() == target.addr().is_ipv4())
                {
                    return None;
                }
                if route.via.is_some_and(|gateway| {
                    gateway.is_ipv4() != target.addr().is_ipv4()
                        || config
                            .assigned_addresses
                            .iter()
                            .any(|local| local.address == gateway)
                }) {
                    return None;
                }
                Some(ManagedIpRoute {
                    target,
                    gateway: route.via,
                    metric: u32::from(route.metric),
                })
            })
            .collect::<Vec<_>>();
        routes.sort_by_key(|route| {
            (
                Reverse(route.target.prefix_len()),
                route.metric,
                route.target,
                route.gateway,
            )
        });
        routes.dedup();
        Some(Self {
            mtu: u16::try_from(config.mtu).ok()?,
            addresses,
            routes,
        })
    }

    /// Return the selected interface addresses for host-owned neighbor discovery.
    /// Synthetic link-local addresses are left out because the host owns the interface.
    pub fn neighbor_addresses(&self) -> Vec<AddressPrefix> {
        self.addresses
            .iter()
            .map(|address| AddressPrefix {
                address: address.addr(),
                prefix_len: address.prefix_len(),
            })
            .collect()
    }

    /// Choose one route per prefix and install direct routes before gateway routes.
    /// Metric zero is the lowest preference value. Equal metrics are resolved by
    /// target and gateway so reordering a configuration does not move routes.
    pub fn installation_routes(&self) -> Vec<ManagedIpRoute> {
        let mut selected = BTreeSet::new();
        let mut routes: Vec<_> = self
            .routes
            .iter()
            .copied()
            .filter(|route| selected.insert(route.target))
            .collect();
        routes.sort_by_key(|route| route.gateway.is_some());
        routes
    }

    /// Return the managed next hop for an IP packet when one applies.
    pub fn gateway(&self, packet: &[u8]) -> Option<IpAddr> {
        let destination = match packet.first()? >> 4 {
            4 => IpAddr::from(Ipv4Addr::from(
                <[u8; 4]>::try_from(packet.get(16..20)?).ok()?,
            )),
            6 => IpAddr::from(Ipv6Addr::from(
                <[u8; 16]>::try_from(packet.get(24..40)?).ok()?,
            )),
            _ => return None,
        };
        let route = self
            .routes
            .iter()
            .find(|route| route.target.contains(&destination))?;
        if self.addresses.iter().any(|prefix| {
            prefix.prefix_len() >= route.target.prefix_len() && prefix.contains(&destination)
        }) {
            return None;
        }
        route.gateway
    }
}

fn allowed(address: IpAddr, allow_global: bool) -> bool {
    match address_scope(address) {
        AddressScope::Private | AddressScope::PseudoPrivate | AddressScope::Shared => true,
        AddressScope::Global => allow_global,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ManagedDns, ManagedRoute};

    fn prefix(cidr: &str) -> AddressPrefix {
        let network: IpNet = cidr.parse().unwrap();
        AddressPrefix {
            address: network.addr(),
            prefix_len: network.prefix_len(),
        }
    }

    fn route(target: &str, gateway: Option<&str>, metric: u16) -> ManagedRoute {
        ManagedRoute {
            target: prefix(target),
            via: gateway.map(|ip| ip.parse().unwrap()),
            flags: 0,
            metric,
        }
    }

    #[test]
    fn managed_plan_uses_local_addresses_and_dependency_order_in_both_families() {
        let mut config = NetworkConfig {
            id: 1,
            mac: [2, 0, 0, 0, 0, 1],
            name: String::new(),
            status: NetworkStatus::Ok,
            public: false,
            mtu: 1400,
            dhcp: false,
            bridge: false,
            broadcast_enabled: true,
            port_error: 0,
            revision: 1,
            assigned_addresses: vec![
                prefix("10.23.0.2/32"),
                prefix("fd23::2/128"),
                prefix("2606:4700::2/64"),
            ],
            routes: vec![
                route("192.168.50.7/32", Some("10.23.0.1"), 7),
                route("fd42::7/128", Some("fd23::1"), 7),
                route("192.168.50.7/32", Some("10.23.0.2"), 0),
                route("fd42::7/128", Some("fd23::2"), 0),
                route("192.168.50.7/32", Some("10.23.0.3"), 10),
                route("fd42::7/128", Some("fd23::3"), 10),
                route("192.168.50.7/32", Some("10.23.0.1"), 7),
                route("10.23.0.0/24", None, 0),
                route("fd23::/64", None, 0),
            ],
            multicast_subscriptions: Vec::new(),
            dns: ManagedDns {
                domain: String::new(),
                servers: Vec::new(),
            },
            authentication_url: String::new(),
            sso: None,
        };
        let plan = ManagedIpPlan::from_config(&config, false).unwrap();
        assert_eq!(
            plan.neighbor_addresses(),
            [prefix("10.23.0.2/32"), prefix("fd23::2/128")]
        );
        assert!(
            ManagedIpPlan::from_config(&config, true)
                .unwrap()
                .neighbor_addresses()
                .contains(&prefix("2606:4700::2/64"))
        );
        assert_eq!(plan.routes.len(), 6);
        let installed = plan.installation_routes();
        assert!(installed[..2].iter().all(|route| route.gateway.is_none()));
        assert_eq!(installed.len(), 4);
        assert!(installed[2..].iter().all(|route| route.metric == 7));
        let mut ipv4 = [0; 20];
        ipv4[0] = 0x45;
        ipv4[16..20].copy_from_slice(&[192, 168, 50, 7]);
        let mut ipv6 = [0; 40];
        ipv6[0] = 0x60;
        ipv6[24..].copy_from_slice(&"fd42::7".parse::<Ipv6Addr>().unwrap().octets());
        assert_eq!(plan.gateway(&ipv4), Some("10.23.0.1".parse().unwrap()));
        assert_eq!(plan.gateway(&ipv6), Some("fd23::1".parse().unwrap()));

        config.routes.reverse();
        config.assigned_addresses.reverse();
        assert_eq!(ManagedIpPlan::from_config(&config, false).unwrap(), plan);
        config.routes.retain(|route| route.metric != 7);
        let updated = ManagedIpPlan::from_config(&config, false).unwrap();
        assert_eq!(updated.gateway(&ipv4), Some("10.23.0.3".parse().unwrap()));
        assert_eq!(updated.gateway(&ipv6), Some("fd23::3".parse().unwrap()));

        config.assigned_addresses = vec![prefix("2606:4700::2/64")];
        assert!(ManagedIpPlan::from_config(&config, false).is_none());
        config.status = NetworkStatus::AccessDenied;
        assert!(ManagedIpPlan::from_config(&config, true).is_none());
    }
}
