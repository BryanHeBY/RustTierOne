//! Reconcile address assignment and interface-owned routes on Darwin utun.

use std::collections::BTreeSet;
use std::io;
use std::net::IpAddr;

use ipnet::IpNet;
use route_manager::{Route, RouteManager};
use rusttier::ManagedIpPlan;
use tun_rs::{AsyncDevice, DeviceBuilder, Layer};

pub(crate) struct Adapter {
    pub(crate) device: AsyncDevice,
    pub(crate) applied: ManagedIpPlan,
    manager: RouteManager,
    owned: BTreeSet<IpNet>,
    address_keys: BTreeSet<IpAddr>,
    pub(crate) index: u32,
    pub(crate) name: String,
}

pub(crate) enum Applied {
    Complete,
    Retry,
    Retire,
}

impl Adapter {
    pub(crate) fn open(mtu: u16) -> io::Result<Self> {
        let device = DeviceBuilder::new()
            .layer(Layer::L3)
            .mtu(mtu)
            .associate_route(false)
            .build_async()
            .map_err(|error| io::Error::new(error.kind(), format!("create utun: {error}")))?;
        Ok(Self {
            index: device.if_index()?,
            name: device.name()?,
            device,
            applied: ManagedIpPlan {
                mtu,
                addresses: Vec::new(),
                routes: Vec::new(),
            },
            manager: RouteManager::new()?,
            owned: BTreeSet::new(),
            address_keys: BTreeSet::new(),
        })
    }

    /// Route table loads and config ioctls run in a bounded blocking pass.
    pub(crate) fn apply(&mut self, plan: &ManagedIpPlan) -> Applied {
        match self.reconcile(plan) {
            Ok(result) => result,
            Err(error) => {
                eprintln!("could not reconcile utun configuration: {error}");
                Applied::Retry
            }
        }
    }

    fn reconcile(&mut self, plan: &ManagedIpPlan) -> io::Result<Applied> {
        // One table snapshot covers the entire withdrawal batch. Even if it
        // becomes stale before close, the kernel retires routes by interface.
        let before = self.interface_routes()?;
        let prefixes = InterfaceRoutes::from_plan(plan, &plan.addresses).prefixes();
        self.owned.retain(|target| before.contains(target));
        if self.owned.iter().any(|target| !prefixes.contains(target)) {
            return Ok(Applied::Retire);
        }

        let mtu = self.device.mtu().and_then(|current| {
            if current == plan.mtu {
                Ok(())
            } else {
                self.device.set_mtu(plan.mtu)
            }
        });
        if let Err(error) = &mtu {
            eprintln!("could not set utun MTU {}: {error}", plan.mtu);
        } else {
            self.applied.mtu = plan.mtu;
        }

        let addresses_complete = self.sync_addresses(&plan.addresses)?;
        let confirmed = InterfaceRoutes::from_plan(plan, &self.applied.addresses);
        let mut need_readback = false;
        for target in &confirmed.direct {
            need_readback |= self.install(*target, &before);
        }
        let after_direct = if need_readback {
            self.interface_routes()?
        } else {
            before
        };
        need_readback = false;
        for route in &confirmed.managed {
            if let Some(gateway) = route.gateway {
                if !gateway_is_on_link(
                    gateway,
                    &self.applied.addresses,
                    &confirmed.direct,
                    &after_direct,
                ) {
                    continue;
                }
                // Specify the utun link itself in the kernel row. The overlay
                // next hop is selected below, irrespective of physical routes
                // to the same IP address in the system table.
                need_readback |= self.install(route.target, &after_direct);
            }
        }
        let actual = if need_readback {
            self.interface_routes()?
        } else {
            after_direct
        };
        let expected_routes = confirmed.managed.len();
        self.applied.routes = confirmed
            .managed
            .into_iter()
            .filter(|route| {
                actual.contains(&route.target)
                    && route.gateway.is_none_or(|gateway| {
                        gateway_is_on_link(
                            gateway,
                            &self.applied.addresses,
                            &confirmed.direct,
                            &actual,
                        )
                    })
            })
            .collect();
        self.applied
            .routes
            .sort_by_key(|route| std::cmp::Reverse(route.target.prefix_len()));
        let all_routes = prefixes.into_iter().all(|target| actual.contains(&target));
        let complete = all_routes
            && self.applied.routes.len() == expected_routes
            && addresses_complete
            && mtu.is_ok();
        Ok(if complete {
            Applied::Complete
        } else {
            Applied::Retry
        })
    }

    fn interface_routes(&mut self) -> io::Result<BTreeSet<IpNet>> {
        Ok(self
            .manager
            .list()?
            .into_iter()
            .filter_map(|row| on_link_prefix(&row, self.index))
            .collect())
    }

    fn install(&mut self, target: IpNet, current: &BTreeSet<IpNet>) -> bool {
        if current.contains(&target) {
            return false;
        }
        let row = Route::new(target.network(), target.prefix_len()).with_if_index(self.index);
        match self.manager.add(&row) {
            Ok(()) => {
                self.owned.insert(target);
                true
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                // An administrator can add a route after the snapshot.
                // Read back the row without claiming ownership.
                true
            }
            Err(error) => {
                eprintln!("could not add utun route {target}: {error}");
                false
            }
        }
    }

    fn sync_addresses(&mut self, desired: &[IpNet]) -> io::Result<bool> {
        self.address_keys.extend(desired.iter().map(IpNet::addr));
        self.applied.addresses.clear();
        let before = interface_addresses(self.index)?;
        for (&address, &current) in &before {
            if self.address_keys.contains(&address)
                && !desired.contains(&current)
                && let Err(error) = self.device.remove_address(address)
            {
                eprintln!("could not remove utun address {address}: {error}");
            }
        }
        let mut changed = before.values().any(|address| {
            self.address_keys.contains(&address.addr()) && !desired.contains(address)
        });
        for address in desired {
            if before.get(&address.addr()) == Some(address) {
                continue;
            }
            let prefix = address.prefix_len();
            let assignment = match address.addr() {
                IpAddr::V4(ip) => self.device.add_address_v4(ip, prefix),
                IpAddr::V6(ip) => self.device.add_address_v6(ip, prefix),
            };
            match assignment {
                Ok(()) => changed = true,
                Err(error) => eprintln!("could not assign utun address {address}: {error}"),
            }
        }
        let actual = if changed {
            interface_addresses(self.index)?
        } else {
            before
        };
        self.address_keys.retain(|address| {
            actual.contains_key(address) || desired.iter().any(|prefix| prefix.addr() == *address)
        });
        self.applied.addresses.extend(
            desired
                .iter()
                .filter(|address| actual.get(&address.addr()) == Some(*address)),
        );
        let stale = self
            .address_keys
            .iter()
            .filter_map(|address| actual.get(address))
            .any(|address| !desired.contains(address));
        Ok(!stale && self.applied.addresses == desired)
    }
}

fn interface_addresses(index: u32) -> io::Result<std::collections::BTreeMap<IpAddr, IpNet>> {
    Ok(getifaddrs::getifaddrs()?
        .filter(|interface| interface.index == Some(index))
        .filter_map(|interface| {
            let address = interface.address.ip_addr()?;
            let mask = interface.address.netmask()?;
            let prefix = IpNet::with_netmask(address, mask).ok()?;
            Some((address, prefix))
        })
        .collect())
}

struct InterfaceRoutes {
    direct: BTreeSet<IpNet>,
    managed: Vec<rusttier::ManagedIpRoute>,
}

impl InterfaceRoutes {
    fn from_plan(plan: &ManagedIpPlan, addresses: &[IpNet]) -> Self {
        let managed = installation_routes(plan, addresses);
        let direct = addresses
            .iter()
            .filter(|prefix| prefix.addr().is_ipv4() && prefix.prefix_len() < 32)
            .map(IpNet::trunc)
            .chain(
                managed
                    .iter()
                    .filter(|route| route.gateway.is_none())
                    .map(|route| route.target),
            )
            .collect();
        Self { direct, managed }
    }

    fn prefixes(&self) -> BTreeSet<IpNet> {
        self.direct
            .iter()
            .copied()
            .chain(self.managed.iter().map(|route| route.target))
            .collect()
    }
}

fn installation_routes(plan: &ManagedIpPlan, addresses: &[IpNet]) -> Vec<rusttier::ManagedIpRoute> {
    let mut routes = plan.installation_routes_for(addresses);
    // Longer prefixes can take precedence without replacing the physical
    // defaults that sockets pinned with IP_BOUND_IF still need.
    let defaults: Vec<_> = routes
        .extract_if(.., |route| route.target.prefix_len() == 0)
        .collect();
    for default in defaults {
        let halves = default.target.subnets(1).expect("split a default prefix");
        for target in halves {
            if !routes.iter().any(|route| route.target == target)
                && !addresses.iter().any(|address| address.trunc() == target)
            {
                routes.push(rusttier::ManagedIpRoute { target, ..default });
            }
        }
    }
    routes
}

fn on_link_prefix(row: &Route, index: u32) -> Option<IpNet> {
    if row.if_index() != Some(index) || row.if_scope() {
        return None;
    }
    let prefix = IpNet::new(row.destination(), row.prefix()).ok()?.trunc();
    // An address-created Darwin link route can report the interface's local
    // address as its gateway. An explicitly installed utun row is AF_LINK.
    row.gateway()
        .is_none_or(|ip| prefix.contains(&ip))
        .then_some(prefix)
}

fn gateway_is_on_link(
    gateway: IpAddr,
    addresses: &[IpNet],
    direct: &BTreeSet<IpNet>,
    rows: &BTreeSet<IpNet>,
) -> bool {
    (gateway.is_ipv6() && addresses.iter().any(|address| address.contains(&gateway)))
        || direct
            .iter()
            .any(|prefix| prefix.contains(&gateway) && rows.contains(prefix))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusttier::ManagedIpRoute;

    #[test]
    fn defaults_keep_both_physical_defaults_and_explicit_overlay_routes() {
        let prefixes = [
            "10.1.0.1/24".parse().unwrap(),
            "fd00::1/64".parse().unwrap(),
        ];
        let route = |target: &str, gateway: &str| ManagedIpRoute {
            target: target.parse().unwrap(),
            gateway: Some(gateway.parse().unwrap()),
            metric: 1,
        };
        let explicit = route("128.0.0.0/1", "10.1.0.3");
        let plan = ManagedIpPlan {
            mtu: 1400,
            addresses: prefixes.to_vec(),
            routes: vec![
                explicit,
                route("0.0.0.0/0", "10.1.0.2"),
                route("::/0", "fd00::2"),
            ],
        };
        let routes = installation_routes(&plan, &prefixes);
        assert_eq!(
            routes,
            [
                explicit,
                route("0.0.0.0/1", "10.1.0.2"),
                route("::/1", "fd00::2"),
                route("8000::/1", "fd00::2"),
            ]
        );
    }
}
