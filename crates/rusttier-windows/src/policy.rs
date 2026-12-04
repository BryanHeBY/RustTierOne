//! Select Windows TUN addresses and L3 routes from the current controller configuration.

use std::cmp::Reverse;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use rusttier::{AddressScope, NetworkConfig, NetworkStatus, address_scope};

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct TunPlan {
    pub(crate) mtu: u16,
    pub(crate) addresses: Vec<IpNet>,
    pub(crate) routes: Vec<TunRoute>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TunRoute {
    pub(crate) target: IpNet,
    pub(crate) gateway: Option<IpAddr>,
    pub(crate) metric: u32,
}

impl TunPlan {
    pub(crate) fn from_config(config: &NetworkConfig, allow_global: bool) -> Option<Self> {
        if config.status != NetworkStatus::Ok {
            return None;
        }
        let addresses = config
            .assigned_addresses
            .iter()
            .filter(|prefix| allowed(prefix.address, allow_global))
            .filter_map(|prefix| IpNet::new(prefix.address, prefix.prefix_len).ok())
            .collect::<Vec<_>>();
        if addresses.is_empty() {
            return None;
        }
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
                if route
                    .via
                    .is_some_and(|gateway| gateway.is_ipv4() != target.addr().is_ipv4())
                {
                    return None;
                }
                Some(TunRoute {
                    target,
                    gateway: route.via,
                    metric: u32::from(route.metric).max(1),
                })
            })
            .collect::<Vec<_>>();
        routes.sort_by_key(|route| (Reverse(route.target.prefix_len()), route.metric));
        Some(Self {
            mtu: u16::try_from(config.mtu).ok()?,
            addresses,
            routes,
        })
    }

    pub(crate) fn gateway(&self, packet: &[u8]) -> Option<IpAddr> {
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
