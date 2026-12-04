//! Reconcile managed addresses and routes on a single Darwin utun device.

use std::io;
use std::net::IpAddr;

use ipnet::IpNet;
use route_manager::{Route, RouteManager};
use rusttier::{ManagedIpPlan, ManagedIpRoute};
use tun_rs::{AsyncDevice, DeviceBuilder, Layer};

pub(crate) struct Adapter {
    pub(crate) device: AsyncDevice,
    pub(crate) applied: ManagedIpPlan,
    routes: Routes,
    index: u32,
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
            device,
            applied: ManagedIpPlan {
                mtu,
                addresses: Vec::new(),
                routes: Vec::new(),
            },
            routes: Routes {
                manager: RouteManager::new()?,
                installed: Vec::new(),
            },
        })
    }

    pub(crate) fn apply(&mut self, plan: &ManagedIpPlan) {
        if self.applied.mtu != plan.mtu {
            match self.device.set_mtu(plan.mtu) {
                Ok(()) => self.applied.mtu = plan.mtu,
                Err(error) => eprintln!("could not set utun MTU {}: {error}", plan.mtu),
            }
        }
        self.applied.addresses.retain(|address| {
            if plan.addresses.contains(address) {
                return true;
            }
            if let Err(error) = self.device.remove_address(address.addr()) {
                eprintln!("could not remove utun address {address}: {error}");
                return true;
            }
            false
        });
        for &address in &plan.addresses {
            if self.applied.addresses.contains(&address) {
                continue;
            }
            let prefix = address.prefix_len();
            let result = match address.addr() {
                IpAddr::V4(addr) => self.device.add_address_v4(addr, prefix),
                // Darwin installs the connected IPv6 prefix with the address.
                IpAddr::V6(addr) => self.device.add_address_v6(addr, prefix),
            };
            match result {
                Ok(()) => self.applied.addresses.push(address),
                Err(error) => eprintln!("could not assign utun address {address}: {error}"),
            }
        }

        // Connected IPv4 prefixes must precede all controller routes that use them.
        let connected: Vec<_> = self
            .applied
            .addresses
            .iter()
            .filter(|address| plan.addresses.contains(address))
            .copied()
            .collect();
        let mut prefixes = std::collections::BTreeSet::new();
        let mut desired: Vec<_> = connected
            .iter()
            .filter(|address| address.addr().is_ipv4() && address.prefix_len() < 32)
            .filter(|address| prefixes.insert(address.trunc()))
            .map(|address| Entry::new(address.trunc(), None, Some(address.addr()), self.index))
            .collect();
        let selected = plan.installation_routes();
        for route in &selected {
            if !connected
                .iter()
                .any(|address| address.addr().is_ipv4() == route.target.addr().is_ipv4())
                || connected
                    .iter()
                    .any(|address| address.trunc() == route.target)
            {
                continue;
            }
            desired.push(Entry::new(route.target, Some(*route), None, self.index));
        }
        self.routes.reconcile(&desired);
        // Keep longest-prefix lookup order even when the kernel retained an old gateway.
        self.applied.routes = selected
            .iter()
            .filter_map(|route| {
                self.routes
                    .installed
                    .iter()
                    .find(|entry| entry.target == route.target)?
                    .managed
            })
            .collect();
        self.applied
            .routes
            .sort_by_key(|route| std::cmp::Reverse(route.target.prefix_len()));
        self.applied.addresses.sort_unstable();
    }
}

struct Routes {
    manager: RouteManager,
    installed: Vec<Entry>,
}

#[derive(Clone)]
struct Entry {
    target: IpNet,
    managed: Option<ManagedIpRoute>,
    local: Option<IpAddr>,
    route: Route,
    owned: bool,
}

impl Entry {
    fn new(
        target: IpNet,
        managed: Option<ManagedIpRoute>,
        local: Option<IpAddr>,
        index: u32,
    ) -> Self {
        let mut route = Route::new(target.network(), target.prefix_len()).with_if_index(index);
        if let Some(gateway) = managed.and_then(|route| route.gateway) {
            route = route.with_gateway(gateway);
        }
        Self {
            target,
            managed,
            local,
            route,
            owned: false,
        }
    }
}

impl Routes {
    fn reconcile(&mut self, desired: &[Entry]) {
        // Detach dependent routes before withdrawing their on-link prefixes.
        for entry in std::mem::take(&mut self.installed).into_iter().rev() {
            if desired.iter().any(|next| next.target == entry.target) || !self.withdraw(&entry) {
                self.installed.push(entry);
            }
        }
        self.installed.reverse();
        for next in desired {
            let previous = self
                .installed
                .iter()
                .position(|entry| entry.target == next.target);
            let old = if let Some(position) = previous {
                let entry = &mut self.installed[position];
                if same_route(&entry.route, next) && entry.local == next.local {
                    entry.managed = next.managed;
                    continue;
                }
                if !self.withdraw(&self.installed[position].clone()) {
                    continue;
                }
                Some(self.installed.remove(position))
            } else {
                None
            };
            if let Err(error) = self.install(next.clone()) {
                eprintln!(
                    "could not install utun route {} via {:?}: {error}",
                    next.target,
                    next.route.gateway()
                );
                if let Some(old) = old.filter(|entry| entry.owned)
                    && let Err(error) = self.install(old)
                {
                    eprintln!("could not restore utun route {}: {error}", next.target);
                }
            }
        }
        self.installed
            .sort_by_key(|entry| entry.route.gateway().is_some());
    }

    fn install(&mut self, mut entry: Entry) -> io::Result<()> {
        match self.manager.add(&entry.route) {
            Ok(()) => entry.owned = true,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                let matching = self
                    .manager
                    .list()?
                    .iter()
                    .any(|route| same_route(route, &entry));
                if !matching {
                    return Err(error);
                }
                entry.owned = false;
            }
            Err(error) => return Err(error),
        }
        self.installed.push(entry);
        Ok(())
    }

    fn withdraw(&mut self, entry: &Entry) -> bool {
        if !entry.owned {
            return true;
        }
        // PF_ROUTE deletes an unscoped key by destination and mask. Recheck its
        // current interface and next hop for live updates. On teardown, closing
        // utun lets the kernel remove routes by interface, including connected
        // routes, without sending a destination-only delete.
        let result = self.manager.list().and_then(|routes| {
            if routes.iter().any(|route| same_route(route, entry)) {
                self.manager.delete(&entry.route)?;
            }
            Ok(())
        });
        match result {
            Ok(()) => true,
            Err(error) if error.raw_os_error() == Some(libc::ESRCH) => true,
            Err(error) => {
                eprintln!("could not withdraw utun route {}: {error}", entry.target);
                false
            }
        }
    }
}

fn same_route(route: &Route, entry: &Entry) -> bool {
    route.destination() == entry.route.destination()
        && route.prefix() == entry.route.prefix()
        && route.if_index() == entry.route.if_index()
        && route.if_scope() == entry.route.if_scope()
        && (route.gateway() == entry.route.gateway()
            || (entry.route.gateway().is_none() && route.gateway() == entry.local))
}
