//! Reconciles overlay addresses on a Linux interface and tracks which addresses it owns.

use std::collections::BTreeSet;
use std::io;

use ipnet::IpNet;
use netlink_packet_route::address::{AddressAttribute, AddressMessage};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};

use crate::netlink;

/// Reconciles exact addresses and prefixes on a single Linux interface.
/// Only removes addresses it installed itself.
#[derive(Default)]
pub struct ManagedAddresses {
    actual: Vec<IpNet>,
    desired: BTreeSet<IpNet>,
    owned: BTreeSet<IpNet>,
    last_error: Option<String>,
}

impl ManagedAddresses {
    /// Replace the desired address and prefix set for the next reconciliation.
    pub fn set_desired(&mut self, addresses: BTreeSet<IpNet>) {
        self.desired = addresses;
    }

    /// Return the addresses observed during the last successful reconciliation.
    pub fn actual(&self) -> &[IpNet] {
        &self.actual
    }

    /// Return the address and prefix set requested by the caller.
    pub fn desired(&self) -> &BTreeSet<IpNet> {
        &self.desired
    }

    /// Apply the desired set. Report newly observed mutation errors and retry
    /// pending changes when called again. Return whether observed addresses changed.
    ///
    /// Use a separate reconciler for each interface so address ownership stays
    /// tied to that interface. A snapshot error is returned to the caller.
    /// Individual address changes that fail are retried on the next call.
    pub async fn reconcile(
        &mut self,
        index: u32,
        name: &str,
        on_error: impl FnOnce(&str),
    ) -> io::Result<bool> {
        let mut actual = interface_addresses(index, name)?;
        // Addresses removed outside this reconciler no longer count as owned.
        self.owned.retain(|net| actual.contains(net));
        let mut failure = None;
        let mut removed = false;
        for net in self
            .owned
            .difference(&self.desired)
            .copied()
            .collect::<Vec<_>>()
        {
            match change(index, net, false).await {
                Ok(()) => {
                    self.owned.remove(&net);
                    removed = true;
                }
                Err(error) if error.raw_os_error() == Some(libc::EADDRNOTAVAIL) => {
                    self.owned.remove(&net);
                    removed = true;
                }
                Err(error) => failure = Some(format!("could not remove {net}: {error}")),
            }
        }
        // A kernel may drop secondary IPv4 addresses along with their primary.
        if removed {
            actual = interface_addresses(index, name)?;
            self.owned.retain(|net| actual.contains(net));
        }
        let mut added = false;
        for &net in &self.desired {
            if actual.contains(&net) {
                continue;
            }
            match change(index, net, true).await {
                Ok(()) => {
                    self.owned.insert(net);
                    actual.push(net);
                    added = true;
                }
                Err(error) if error.raw_os_error() == Some(libc::EEXIST) => {
                    // An administrator may have installed the address after the snapshot.
                    actual = interface_addresses(index, name)?;
                    if !actual.contains(&net) {
                        failure = Some(format!("could not add {net}: {error}"));
                    }
                }
                Err(error) => failure = Some(format!("could not add {net}: {error}")),
            }
        }
        if failure != self.last_error {
            if let Some(error) = &failure {
                on_error(error);
            }
            self.last_error = failure;
        }
        let changed = added || removed || actual != self.actual;
        self.actual = actual;
        Ok(changed)
    }
}

/// Read the current IPv4 and IPv6 prefixes without changing the interface.
/// The name identifies the interface on systems that omit its index from the address list.
pub fn interface_addresses(index: u32, name: &str) -> io::Result<Vec<IpNet>> {
    Ok(getifaddrs::getifaddrs()?
        .filter(|entry| match entry.index {
            Some(actual) => actual == index,
            None => entry.name.split(':').next() == Some(name),
        })
        .filter_map(|entry| {
            let ip = entry.address.ip_addr()?;
            let prefix = ipnet::ip_mask_to_prefix(entry.address.netmask()?).ok()?;
            IpNet::new(ip, prefix).ok()
        })
        .collect())
}

async fn change(index: u32, net: IpNet, add: bool) -> io::Result<()> {
    let mut address = AddressMessage::default();
    address.header.index = index;
    address.header.prefix_len = net.prefix_len();
    address.header.family = match net {
        IpNet::V4(_) => AddressFamily::Inet,
        IpNet::V6(_) => AddressFamily::Inet6,
    };
    address
        .attributes
        .push(AddressAttribute::Address(net.addr()));
    if let IpNet::V4(v4) = net {
        address.attributes.push(AddressAttribute::Local(net.addr()));
        if add {
            address
                .attributes
                .push(AddressAttribute::Broadcast(v4.broadcast()));
        }
    }

    let message = if add {
        RouteNetlinkMessage::NewAddress(address)
    } else {
        RouteNetlinkMessage::DelAddress(address)
    };
    netlink::change(message, add).await
}
