//! Attach authorized RustTier networks to Windows Wintun and Ethernet TAP interfaces.

#![cfg(windows)]
#![warn(missing_docs)]

mod device;
mod dns;
pub mod socket;
mod tap;
mod wintun;

use std::net::{Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use rusttier::{AddressPrefix, ManagedIpPlan, ManagedIpRoute, NetworkConfig};
use tokio::sync::watch;

pub use dns::{DnsOwner, DnsRule};
pub use tap::serve_ethernet_tap;
pub use wintun::{serve_managed_tun, serve_tun};

/// Host policy for the controller's IP configuration on a virtual interface.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TunPolicy {
    /// Install the controller's addresses and routes on the adapter.
    pub allow_managed: bool,
    /// Also accept globally scoped addresses and routes when managed IP is enabled.
    pub allow_global: bool,
    /// Install the controller's default routes while the underlay is available.
    pub allow_default: bool,
    /// Restrict managed addresses and routes to these prefixes when the list is nonempty.
    pub allowed_prefixes: Vec<IpNet>,
}

impl TunPolicy {
    fn permits(&self, network: IpNet) -> bool {
        self.allow_managed
            && (self.allowed_prefixes.is_empty()
                || self
                    .allowed_prefixes
                    .iter()
                    .any(|prefix| prefix.contains(&network)))
    }

    fn plan(&self, config: &NetworkConfig) -> Option<ManagedIpPlan> {
        let mut plan = ManagedIpPlan::from_config_with_default_routes(
            config,
            self.allow_global,
            self.allow_default,
        )?;
        plan.addresses.retain(|address| self.permits(*address));
        plan.routes.retain(|route| self.permits(route.target));
        plan.routes = plan
            .routes
            .into_iter()
            .flat_map(split_default_route)
            .collect();
        Some(plan)
    }
}

/// A live Windows overlay adapter and its confirmed managed IP addresses.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InterfaceState {
    /// Windows interface index, used to exclude the adapter from the underlay.
    pub index: u32,
    /// Name displayed by Windows and the management API.
    pub name: String,
    /// Managed addresses that are ready for use on the interface.
    pub addresses: Vec<AddressPrefix>,
}

struct PublishedInterface(watch::Sender<Option<InterfaceState>>);

impl PublishedInterface {
    fn update(&self, state: Option<InterfaceState>) {
        self.0.send_if_modified(|current| {
            if *current == state {
                return false;
            }
            *current = state;
            true
        });
    }
}

impl Drop for PublishedInterface {
    fn drop(&mut self) {
        self.update(None);
    }
}

fn split_default_route(route: ManagedIpRoute) -> impl Iterator<Item = ManagedIpRoute> {
    // More specific halves let the overlay take the default without mutating the physical route.
    let (first, second) = match route.target {
        IpNet::V4(network) if network.prefix_len() == 0 => (
            Ipv4Net::new_assert(Ipv4Addr::UNSPECIFIED, 1).into(),
            Some(Ipv4Net::new_assert(Ipv4Addr::new(128, 0, 0, 0), 1).into()),
        ),
        IpNet::V6(network) if network.prefix_len() == 0 => (
            Ipv6Net::new_assert(Ipv6Addr::UNSPECIFIED, 1).into(),
            Some(Ipv6Net::new_assert(Ipv6Addr::from_bits(1 << 127), 1).into()),
        ),
        target => (target, None),
    };
    std::iter::once(first)
        .chain(second)
        .map(move |target| ManagedIpRoute { target, ..route })
}

#[cfg(test)]
#[test]
fn splits_only_default_routes_in_both_families() {
    for (target, gateway, expected) in [
        ("0.0.0.0/0", "10.1.0.1", &["0.0.0.0/1", "128.0.0.0/1"][..]),
        ("::/0", "fd00::1", &["::/1", "8000::/1"][..]),
        ("10.2.0.0/16", "10.1.0.1", &["10.2.0.0/16"][..]),
    ] {
        let route = ManagedIpRoute {
            target: target.parse().unwrap(),
            gateway: Some(gateway.parse().unwrap()),
            metric: 20,
        };
        let split: Vec<_> = split_default_route(route).collect();
        assert_eq!(
            split
                .iter()
                .map(|route| route.target.to_string())
                .collect::<Vec<_>>(),
            expected
        );
        assert!(
            split
                .iter()
                .all(|part| part.gateway == route.gateway && part.metric == route.metric)
        );
    }
}
