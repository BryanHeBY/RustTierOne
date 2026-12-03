//! Reconcile controller routes with Linux routing state and local network policy.

use std::collections::{BTreeSet, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use netlink_packet_route::route::{
    RouteAttribute, RouteMessage, RouteProtocol, RouteScope, RouteType,
};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use route_manager::{AsyncRouteManager, Route};
use rusttier::NetworkConfig;
use rusttier_linux::netlink;

use crate::policy::NetworkPolicy;

const GATEWAY_METRIC: u32 = 5000;
const IPV6_DEFAULT_METRIC: u32 = 1024;

pub struct ManagedRoutes {
    index: u32,
    manager: AsyncRouteManager,
    installed: Vec<Route>,
    last_error: Option<String>,
}

impl ManagedRoutes {
    pub fn new(index: u32) -> io::Result<Self> {
        Ok(Self {
            index,
            manager: AsyncRouteManager::new()?,
            installed: Vec::new(),
            last_error: None,
        })
    }

    pub async fn apply(
        &mut self,
        config: &NetworkConfig,
        policy: &NetworkPolicy,
        managed: &BTreeSet<IpNet>,
        addresses: &[IpAddr],
        online: bool,
    ) {
        let wanted = desired_routes(config, policy, managed, addresses, self.index, online);
        let error = self.reconcile(&wanted).await;
        if error != self.last_error {
            if let Some(error) = &error {
                eprintln!("rusttier-one routes for {:016x}: {error}", config.id);
            }
            self.last_error = error;
        }
    }

    async fn reconcile(&mut self, wanted: &[(Route, bool)]) -> Option<String> {
        // Linux removes interface-bound routes when the TAP closes. While it
        // exists, only delete records this manager installed successfully.
        if wanted.is_empty() && self.installed.is_empty() {
            return None;
        }
        let actual = match self.manager.list().await {
            Ok(routes) => routes,
            Err(error) => return Some(format!("could not list routes: {error}")),
        };
        self.installed
            .retain(|route| actual.iter().any(|entry| same_route(entry, route)));
        let mut failure = None;
        let mut index = 0;
        while index < self.installed.len() {
            let route = &self.installed[index];
            if !wanted.iter().any(|(wanted, _)| wanted == route) {
                match change(self.index, route, false).await {
                    Ok(()) => {
                        self.installed.swap_remove(index);
                        continue;
                    }
                    Err(error) => {
                        failure = Some(format!("could not delete {}: {error}", prefix(route)))
                    }
                }
            }
            index += 1;
        }

        for (route, may_install) in wanted {
            if !may_install
                || self.installed.contains(route)
                || actual.iter().any(|entry| same_route(entry, route))
            {
                continue;
            }
            match change(self.index, route, true).await {
                Ok(()) => self.installed.push(route.clone()),
                Err(error) => failure = Some(format!("could not add {}: {error}", prefix(route))),
            }
        }
        failure
    }
}

async fn change(index: u32, route: &Route, add: bool) -> io::Result<()> {
    let destination = route.destination();
    let mut message = RouteMessage::default();
    message.header.address_family = match destination {
        IpAddr::V4(_) => AddressFamily::Inet,
        IpAddr::V6(_) => AddressFamily::Inet6,
    };
    message.header.table = route.table();
    message.header.kind = RouteType::Unicast;
    message.header.protocol = RouteProtocol::Static;
    // Linux needs link scope to validate a gateway reached through a direct IPv4 route.
    message.header.scope = if destination.is_ipv4() && route.gateway().is_none() {
        RouteScope::Link
    } else {
        RouteScope::Universe
    };
    message.header.destination_prefix_length = route.prefix();
    message.attributes.extend([
        RouteAttribute::Destination(destination.into()),
        RouteAttribute::Oif(index),
    ]);
    if let Some(gateway) = route.gateway() {
        message
            .attributes
            .push(RouteAttribute::Gateway(gateway.into()));
    }
    if let Some(source) = route.pref_source() {
        message
            .attributes
            .push(RouteAttribute::PrefSource(source.into()));
    }
    if let Some(metric) = route.metric() {
        message.attributes.push(RouteAttribute::Priority(metric));
    }
    let message = if add {
        RouteNetlinkMessage::NewRoute(message)
    } else {
        RouteNetlinkMessage::DelRoute(message)
    };
    match netlink::change(message, add).await {
        // The route we installed is gone, even if a replacement with a
        // different protocol still matches the route listing.
        Err(error) if !add && error.raw_os_error() == Some(libc::ESRCH) => Ok(()),
        result => result,
    }
}

fn prefix(route: &Route) -> String {
    format!("{}/{}", route.destination(), route.prefix())
}

fn same_route(actual: &Route, expected: &Route) -> bool {
    actual.table() == expected.table()
        && actual.destination() == expected.destination()
        && actual.prefix() == expected.prefix()
        && actual.if_index() == expected.if_index()
        && actual.gateway() == expected.gateway()
        && actual.metric() == expected.metric()
        && actual.pref_source() == expected.pref_source()
        && actual.source() == expected.source()
        && actual.source_prefix() == expected.source_prefix()
        && actual.kind() == expected.kind()
}

fn desired_routes(
    config: &NetworkConfig,
    policy: &NetworkPolicy,
    managed: &BTreeSet<IpNet>,
    addresses: &[IpAddr],
    index: u32,
    online: bool,
) -> Vec<(Route, bool)> {
    let connected: HashSet<_> = managed.iter().map(IpNet::trunc).collect();
    let mut targets = HashSet::new();
    let mut routes = Vec::new();
    let mut defaults = Vec::new();
    for route in &config.routes {
        let Ok(target) =
            IpNet::new(route.target.address, route.target.prefix_len).map(|net| net.trunc())
        else {
            continue;
        };
        if !policy.allows(target) || connected.contains(&target) {
            continue;
        }
        let via = route.via.filter(|ip| !ip.is_unspecified());
        if via.is_some_and(|via| {
            via.is_ipv4() != target.addr().is_ipv4()
                || addresses.contains(&via)
                || config.assigned_addresses.iter().any(|p| p.address == via)
        }) {
            continue;
        }
        let Some(source) = addresses
            .iter()
            .copied()
            .filter(|address| address.is_ipv4() == target.addr().is_ipv4())
            .max_by_key(|&address| matching_bits(address, target.addr()))
        else {
            continue;
        };
        if !targets.insert(target) {
            continue;
        }
        let build = |target: IpNet| {
            let mut result = Route::new(target.addr(), target.prefix_len())
                .with_if_index(index)
                .with_table(libc::RT_TABLE_MAIN);
            // IPv6 addresses are initially tentative on a TAP. Let the kernel
            // select a usable source after duplicate address detection.
            if source.is_ipv4() {
                result = result.with_pref_source(source);
            }
            if let Some(via) = via {
                // Follow the original Linux client's priority for routes
                // through a peer so a matching physical LAN route wins.
                result = result.with_gateway(via).with_metric(GATEWAY_METRIC);
            } else if target.addr().is_ipv6() {
                // Linux reports this priority when an IPv6 route omits it.
                result = result.with_metric(IPV6_DEFAULT_METRIC);
            }
            result
        };
        if target.prefix_len() == 0 {
            // A pair of more-specific routes leaves the physical default in
            // place for device-bound UDP and preserves existing LAN routes.
            let upper = if target.addr().is_ipv4() {
                Ipv4Addr::new(128, 0, 0, 0).into()
            } else {
                Ipv6Addr::from(1u128 << 127).into()
            };
            for addr in [target.addr(), upper] {
                let half = IpNet::new(addr, 1).unwrap();
                defaults.push((half, build(half)));
            }
        } else {
            routes.push((build(target), true));
        }
    }
    // Keep an installed exit during a loss of root connectivity. Only add
    // missing default routes when the node is online.
    routes.extend(
        defaults
            .into_iter()
            .filter_map(|(half, route)| targets.insert(half).then_some((route, online))),
    );
    // Install on-link routes before routes that need a gateway.
    routes.sort_by_key(|(route, _)| route.gateway().is_some());
    routes
}

fn matching_bits(a: IpAddr, b: IpAddr) -> u32 {
    match (a, b) {
        (IpAddr::V4(a), IpAddr::V4(b)) => (u32::from(a) ^ u32::from(b)).leading_zeros(),
        (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a) ^ u128::from(b)).leading_zeros(),
        _ => 0,
    }
}
