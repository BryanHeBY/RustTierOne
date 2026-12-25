//! Route proposal planning and private prefix validation for hosted single-TUN sessions.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rusttier::{NetworkConfig, NetworkStatus};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct NetworkPolicy {
    pub(super) managed: bool,
    pub(super) global: bool,
    pub(super) default_route: bool,
    pub(super) dns: bool,
}

impl NetworkPolicy {
    pub(super) fn from_flags(flags: i32) -> Self {
        Self {
            managed: flags & 1 != 0,
            global: flags & 2 != 0,
            default_route: flags & 4 != 0,
            dns: flags & 8 != 0,
        }
    }
}

#[derive(Deserialize)]
pub(super) struct SelectionEntry {
    pub(super) id: String,
    pub(super) flags: i32,
}

#[derive(Deserialize)]
pub(super) struct SelectionRequest {
    pub(super) generation: i64,
    pub(super) profiles: Vec<SelectionEntry>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct Prefix {
    address: IpAddr,
    len: u8,
}

impl Prefix {
    pub(super) fn new(address: IpAddr, len: u8) -> Option<Self> {
        match address {
            IpAddr::V4(v4) if len <= 32 => {
                let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
                Some(Self {
                    address: IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask)),
                    len,
                })
            }
            IpAddr::V6(v6) if len <= 128 => {
                let mask = if len == 0 {
                    0
                } else {
                    u128::MAX << (128 - len)
                };
                Some(Self {
                    address: IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask)),
                    len,
                })
            }
            _ => None,
        }
    }

    pub(super) fn contains(self, addr: IpAddr) -> bool {
        match (self.address, addr) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = if self.len == 0 {
                    0
                } else {
                    u32::MAX << (32 - self.len)
                };
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = if self.len == 0 {
                    0
                } else {
                    u128::MAX << (128 - self.len)
                };
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }

    pub(super) fn cidr(self) -> String {
        format!("{}/{}", self.address, self.len)
    }
}

pub(super) fn is_supported_private_prefix(address: IpAddr, len: u8) -> bool {
    match address {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            match octets[0] {
                10 => len >= 8,
                100 => len >= 10 && (64..=127).contains(&octets[1]),
                172 => len >= 12 && (16..=31).contains(&octets[1]),
                192 => len >= 16 && octets[1] == 168,
                _ => false,
            }
        }
        IpAddr::V6(v6) => {
            let octets = v6.octets();
            len >= 7 && (octets[0] & 0xfe) == 0xfc
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct HostedSignedNetworkInfo {
    pub(super) network: u64,
    pub(super) revision: u64,
    pub(super) assigned: Vec<String>,
    pub(super) assigned_ipv4: BTreeSet<Ipv4Addr>,
    pub(super) managed: Vec<(String, Option<String>)>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct HostedNetworkPlan {
    pub(super) addresses: Vec<(IpAddr, u8)>,
    pub(super) routes: Vec<(Prefix, Option<IpAddr>)>,
    pub(super) signed: HostedSignedNetworkInfo,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct HostedRoutePlan {
    pub(super) mtu: u16,
    pub(super) networks: BTreeMap<u64, HostedNetworkPlan>,
}

impl HostedRoutePlan {
    pub(super) fn build(
        configs: &BTreeMap<u64, Option<NetworkConfig>>,
        policies: &BTreeMap<u64, NetworkPolicy>,
    ) -> Option<Self> {
        let mut networks = BTreeMap::new();
        let mut seen_addresses = BTreeSet::new();
        let mut seen_prefixes = BTreeSet::new();
        let mut min_mtu = u16::MAX;
        for (&id, config) in configs {
            let Some(config) = config.as_ref() else {
                continue;
            };
            if !policies.get(&id).is_some_and(|p| p.managed)
                || config.status != NetworkStatus::Ok
                || config.public
            {
                continue;
            }
            let Ok(mtu) = u16::try_from(config.mtu) else {
                continue;
            };
            if !(40..=u16::MAX).contains(&mtu) {
                continue;
            }
            let addresses: Vec<(IpAddr, u8)> = config
                .assigned_addresses
                .iter()
                .filter(|prefix| is_supported_private_prefix(prefix.address, prefix.prefix_len))
                .map(|prefix| (prefix.address, prefix.prefix_len))
                .collect();
            if addresses.is_empty() {
                continue;
            }
            let mut routes = Vec::new();
            let mut managed_meta = Vec::new();
            let mut assigned_meta = Vec::new();
            let mut assigned_ipv4 = BTreeSet::new();
            for &(addr, len) in &addresses {
                assigned_meta.push(format!("{addr}/{len}"));
                if let IpAddr::V4(v4) = addr {
                    assigned_ipv4.insert(v4);
                }
                if let Some(prefix) = Prefix::new(addr, len) {
                    routes.push((prefix, None));
                }
            }
            for route in &config.routes {
                if route.target.prefix_len == 0
                    || !is_supported_private_prefix(route.target.address, route.target.prefix_len)
                {
                    continue;
                }
                if !addresses
                    .iter()
                    .any(|(addr, _)| addr.is_ipv4() == route.target.address.is_ipv4())
                {
                    continue;
                }
                let Some(prefix) = Prefix::new(route.target.address, route.target.prefix_len)
                else {
                    continue;
                };
                if route
                    .via
                    .is_some_and(|via| via.is_ipv4() != prefix.address.is_ipv4())
                {
                    continue;
                }
                routes.push((prefix, route.via));
                managed_meta.push((prefix.cidr(), route.via.map(|ip| ip.to_string())));
            }
            let network_prefixes: BTreeSet<_> = routes.iter().map(|(prefix, _)| *prefix).collect();
            if !network_prefixes.is_disjoint(&seen_prefixes)
                || addresses
                    .iter()
                    .any(|(addr, _)| seen_addresses.contains(addr))
            {
                continue;
            }
            seen_addresses.extend(addresses.iter().map(|(addr, _)| *addr));
            seen_prefixes.extend(network_prefixes);
            min_mtu = min_mtu.min(mtu);
            networks.insert(
                id,
                HostedNetworkPlan {
                    addresses,
                    routes,
                    signed: HostedSignedNetworkInfo {
                        network: id,
                        revision: config.revision,
                        assigned: assigned_meta,
                        assigned_ipv4,
                        managed: managed_meta,
                    },
                },
            );
        }
        (!networks.is_empty()).then_some(Self {
            mtu: min_mtu,
            networks,
        })
    }

    pub(super) fn encode_json(
        &self,
        route_handle: i64,
        selection: i64,
        physical_network: i64,
    ) -> String {
        let addresses: Vec<String> = self
            .networks
            .values()
            .flat_map(|n| n.addresses.iter().map(|(a, len)| format!("{a}/{len}")))
            .collect();
        let routes: BTreeSet<String> = self
            .networks
            .values()
            .flat_map(|n| n.routes.iter().map(|(p, _)| p.cidr()))
            .collect();
        let signed_networks: Vec<Value> = self
            .networks
            .values()
            .map(|n| {
                let managed: Vec<Value> = n
                    .signed
                    .managed
                    .iter()
                    .map(|(destination, via)| json!({ "destination": destination, "via": via }))
                    .collect();
                json!({
                    "network": format!("{:016x}", n.signed.network),
                    "revision": n.signed.revision.to_string(),
                    "assigned": n.signed.assigned,
                    "managed": managed,
                })
            })
            .collect();
        json!({
            "routeHandle": route_handle,
            "selection": selection,
            "physicalNetwork": physical_network,
            "plan": {
                "mtu": self.mtu,
                "addresses": addresses,
                "routes": routes,
                "dns": Value::Null,
                "signedNetworks": signed_networks,
            }
        })
        .to_string()
    }

    pub(super) fn route(&self, packet: &[u8]) -> Option<(u64, Option<IpAddr>)> {
        let (source, destination) = packet_endpoints(packet)?;
        let (id, _, via) = self
            .networks
            .iter()
            .flat_map(|(&id, plan)| {
                plan.routes
                    .iter()
                    .map(move |(prefix, via)| (id, *prefix, *via))
            })
            .filter(|(_, prefix, _)| prefix.contains(destination))
            .max_by_key(|(_, prefix, _)| prefix.len)?;
        self.accepts_local_address(id, source).then_some((id, via))
    }

    pub(super) fn accepts_local_address(&self, id: u64, local: IpAddr) -> bool {
        self.networks.contains_key(&id)
            && !self.networks.iter().any(|(&owner, plan)| {
                owner != id && plan.addresses.iter().any(|(addr, _)| *addr == local)
            })
    }

    pub(super) fn local_addresses(&self, id: u64) -> Vec<rusttier::AddressPrefix> {
        self.networks
            .get(&id)
            .map(|plan| {
                plan.addresses
                    .iter()
                    .map(|&(address, prefix_len)| rusttier::AddressPrefix {
                        address,
                        prefix_len,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }
}

pub(super) fn packet_endpoints(packet: &[u8]) -> Option<(IpAddr, IpAddr)> {
    match packet.first()? >> 4 {
        4 => {
            let addr = |start| {
                <[u8; 4]>::try_from(packet.get(start..start + 4)?)
                    .ok()
                    .map(|bytes| IpAddr::V4(Ipv4Addr::from(bytes)))
            };
            Some((addr(12)?, addr(16)?))
        }
        6 => {
            let addr = |start| {
                <[u8; 16]>::try_from(packet.get(start..start + 16)?)
                    .ok()
                    .map(|bytes| IpAddr::V6(Ipv6Addr::from(bytes)))
            };
            Some((addr(8)?, addr(24)?))
        }
        _ => None,
    }
}
