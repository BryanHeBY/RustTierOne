//! Reconciles overlay addresses on a Linux interface and tracks which addresses it owns.

use std::collections::{BTreeSet, HashMap};
use std::io;

use ipnet::IpNet;
use netlink_packet_route::address::{AddressAttribute, AddressFlags, AddressMessage};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};

use crate::netlink;

/// Reconciles exact addresses and prefixes on a single Linux interface.
/// Only removes addresses it installed itself.
#[derive(Default)]
pub struct ManagedAddresses {
    actual: Vec<IpNet>,
    desired: BTreeSet<IpNet>,
    owned: BTreeSet<IpNet>,
    // A missing ACK can mean the kernel already changed the interface. Keep
    // ambiguous addresses separate: a fresh snapshot proves presence, never
    // ownership, and must not authorize us to remove an administrator's address.
    unconfirmed_adds: BTreeSet<IpNet>,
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
        self.reconcile_observed(index, name, interface_addresses(index, name)?, on_error)
            .await
    }

    /// Apply the desired set using a recent snapshot of this interface's addresses.
    ///
    /// The caller supplies the initial snapshot. Kernel responses that can change
    /// the address set trigger a fresh read during reconciliation.
    pub async fn reconcile_observed(
        &mut self,
        index: u32,
        name: &str,
        actual: Vec<IpNet>,
        on_error: impl FnOnce(&str),
    ) -> io::Result<bool> {
        self.reconcile_with(
            actual,
            || interface_addresses(index, name),
            |net, add| change(index, net, add),
            on_error,
        )
        .await
    }

    // Each mutation owns its arguments. Keeping its future independent of
    // the closure borrow lets the daemon spawn the entire TAP task as Send.
    async fn reconcile_with<F>(
        &mut self,
        mut actual: Vec<IpNet>,
        read: impl Fn() -> io::Result<Vec<IpNet>>,
        mut mutate: impl FnMut(IpNet, bool) -> F,
        on_error: impl FnOnce(&str),
    ) -> io::Result<bool>
    where
        F: Future<Output = Result<(), netlink::ChangeError>>,
    {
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
            match mutate(net, false).await {
                Ok(()) => {
                    self.owned.remove(&net);
                    removed = true;
                }
                Err(change) if change.error.raw_os_error() == Some(libc::EADDRNOTAVAIL) => {
                    self.owned.remove(&net);
                    removed = true;
                }
                Err(change) if change.unconfirmed => {
                    actual = read()?;
                    if actual.contains(&net) {
                        failure = Some(format!(
                            "could not confirm removal of {net}: {}",
                            change.error
                        ));
                    } else {
                        self.owned.remove(&net);
                        removed = true;
                    }
                }
                Err(change) => failure = Some(format!("could not remove {net}: {}", change.error)),
            }
        }
        // A kernel may drop secondary IPv4 addresses along with their primary.
        if removed {
            actual = read()?;
            self.owned.retain(|net| actual.contains(net));
        }
        let mut added = false;
        for &net in &self.desired {
            if actual.contains(&net) {
                continue;
            }
            match mutate(net, true).await {
                Ok(()) => {
                    self.owned.insert(net);
                    self.unconfirmed_adds.remove(&net);
                    actual.push(net);
                    added = true;
                }
                Err(change)
                    if change.error.raw_os_error() == Some(libc::EEXIST) || change.unconfirmed =>
                {
                    if change.unconfirmed {
                        self.unconfirmed_adds.insert(net);
                    }
                    // Appearance after the snapshot does not prove who installed it.
                    actual = read()?;
                    if !actual.contains(&net) {
                        failure = Some(format!("could not add {net}: {}", change.error));
                    }
                }
                Err(change) => failure = Some(format!("could not add {net}: {}", change.error)),
            }
        }
        self.unconfirmed_adds
            .retain(|net| self.desired.contains(net) || actual.contains(net));
        if failure.is_none()
            && let Some(net) = self
                .unconfirmed_adds
                .iter()
                .find(|net| actual.contains(net))
        {
            failure = Some(format!(
                "address {net} appeared after an unconfirmed add; ownership cannot be established"
            ));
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

/// A single system-wide address read that can be shared by several interfaces.
#[derive(Default)]
pub struct InterfaceAddressSnapshot {
    indexed: HashMap<u32, Vec<IpNet>>,
    by_name: HashMap<String, Vec<IpNet>>,
}

impl InterfaceAddressSnapshot {
    /// Capture the IPv4 and IPv6 prefixes of all interfaces in the current namespace.
    pub fn read() -> io::Result<Self> {
        let mut snapshot = Self::default();
        for entry in getifaddrs::getifaddrs()? {
            let Some(prefix) = address_prefix(&entry.address) else {
                continue;
            };
            if let Some(index) = entry.index {
                snapshot.indexed.entry(index).or_default().push(prefix);
            } else if let Some(name) = entry.name.split(':').next() {
                snapshot
                    .by_name
                    .entry(name.to_owned())
                    .or_default()
                    .push(prefix);
            }
        }
        Ok(snapshot)
    }

    /// Return the prefixes for one interface, using its name for unindexed entries.
    pub fn addresses(&self, index: u32, name: &str) -> Vec<IpNet> {
        self.indexed
            .get(&index)
            .into_iter()
            .flatten()
            .chain(self.by_name.get(name).into_iter().flatten())
            .copied()
            .collect()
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
        .filter_map(|entry| address_prefix(&entry.address))
        .collect())
}

fn address_prefix(address: &getifaddrs::Address) -> Option<IpNet> {
    let prefix = ipnet::ip_mask_to_prefix(address.netmask()?).ok()?;
    IpNet::new(address.ip_addr()?, prefix).ok()
}

async fn change(index: u32, net: IpNet, add: bool) -> Result<(), netlink::ChangeError> {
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
    match net {
        IpNet::V4(v4) => {
            address.attributes.push(AddressAttribute::Local(net.addr()));
            // /31 has two usable hosts and /32 is a host address.
            if add && v4.prefix_len() < 31 {
                address
                    .attributes
                    .push(AddressAttribute::Broadcast(v4.broadcast()));
            }
        }
        IpNet::V6(_) if add => {
            // Avoid DAD tentative delays on point-to-point/virtual overlay TAP links.
            address
                .attributes
                .push(AddressAttribute::Flags(AddressFlags::Nodad));
        }
        IpNet::V6(_) => {}
    }

    let message = if add {
        RouteNetlinkMessage::NewAddress(address)
    } else {
        RouteNetlinkMessage::DelAddress(address)
    };
    netlink::change_tracked(message, add).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    #[tokio::test]
    async fn exclusive_add_timeout_rechecks_without_claiming_an_ambiguous_address() {
        let address: IpNet = "192.0.2.9/24".parse().unwrap();
        let installed = RefCell::new(Vec::new());
        let reads = Cell::new(0);
        let errors = RefCell::new(Vec::new());
        let mut owner = ManagedAddresses::default();
        owner.set_desired([address].into());
        owner
            .reconcile_with(
                Vec::new(),
                || {
                    reads.set(reads.get() + 1);
                    Ok(installed.borrow().clone())
                },
                |net, add| {
                    std::future::ready({
                        assert!(add);
                        installed.borrow_mut().push(net);
                        Err(netlink::ChangeError {
                            error: io::ErrorKind::TimedOut.into(),
                            unconfirmed: true,
                        })
                    })
                },
                |error| errors.borrow_mut().push(error.to_owned()),
            )
            .await
            .unwrap();
        assert_eq!(reads.get(), 1);
        assert_eq!(owner.actual(), &[address]);
        assert!(owner.owned.is_empty());
        assert!(errors.borrow()[0].contains("ownership cannot be established"));

        owner.set_desired(BTreeSet::new());
        owner
            .reconcile_with(
                vec![address],
                || unreachable!(),
                |_, _| async { panic!("an ambiguous address must never be deleted") },
                |_| unreachable!(),
            )
            .await
            .unwrap();
        assert_eq!(*installed.borrow(), vec![address]);
    }

    #[tokio::test]
    async fn acknowledged_add_is_owned_and_delete_timeout_uses_readback() {
        let address: IpNet = "192.0.2.9/24".parse().unwrap();
        let admin: IpNet = "192.0.2.10/24".parse().unwrap();
        let installed = RefCell::new(vec![admin]);
        let mut owner = ManagedAddresses::default();
        owner.set_desired([address, admin].into());
        owner
            .reconcile_with(
                vec![admin],
                || unreachable!(),
                |net, add| {
                    std::future::ready({
                        assert_eq!((net, add), (address, true));
                        installed.borrow_mut().push(address);
                        Ok(())
                    })
                },
                |_| unreachable!(),
            )
            .await
            .unwrap();
        assert_eq!(owner.owned, [address].into());
        owner.set_desired(BTreeSet::new());
        let current = installed.borrow().clone();
        owner
            .reconcile_with(
                current,
                || Ok(installed.borrow().clone()),
                |net, add| {
                    std::future::ready({
                        assert_eq!((net, add), (address, false));
                        installed.borrow_mut().retain(|item| *item != address);
                        Err(netlink::ChangeError {
                            error: io::ErrorKind::TimedOut.into(),
                            unconfirmed: true,
                        })
                    })
                },
                |_| unreachable!(),
            )
            .await
            .unwrap();
        assert!(owner.owned.is_empty());
        assert_eq!(owner.actual(), &[admin]);
    }

    #[tokio::test]
    async fn negative_ack_neither_reads_back_nor_claims_an_address() {
        let address: IpNet = "192.0.2.9/24".parse().unwrap();
        let mut owner = ManagedAddresses::default();
        owner.set_desired([address].into());
        let failure = RefCell::new(String::new());
        owner
            .reconcile_with(
                Vec::new(),
                || unreachable!(),
                |_, _| {
                    std::future::ready({
                        Err(netlink::ChangeError {
                            error: io::ErrorKind::PermissionDenied.into(),
                            unconfirmed: false,
                        })
                    })
                },
                |error| *failure.borrow_mut() = error.into(),
            )
            .await
            .unwrap();
        assert!(
            owner.owned.is_empty()
                && owner.unconfirmed_adds.is_empty()
                && owner.actual().is_empty()
        );
        assert!(failure.into_inner().contains("could not add"));
    }

    #[tokio::test]
    async fn delayed_visibility_after_timeout_stays_unowned() {
        let address: IpNet = "192.0.2.9/24".parse().unwrap();
        let mut owner = ManagedAddresses::default();
        owner.set_desired([address].into());
        owner
            .reconcile_with(
                Vec::new(),
                || Ok(Vec::new()),
                |_, _| {
                    std::future::ready({
                        Err(netlink::ChangeError {
                            error: io::ErrorKind::TimedOut.into(),
                            unconfirmed: true,
                        })
                    })
                },
                |_| {},
            )
            .await
            .unwrap();
        assert!(owner.unconfirmed_adds.contains(&address));
        let mut warning = String::new();
        owner
            .reconcile_with(
                vec![address],
                || unreachable!(),
                |_, _| async { unreachable!() },
                |value| warning = value.to_owned(),
            )
            .await
            .unwrap();
        assert!(warning.contains("ownership cannot be established"));
        owner.set_desired(BTreeSet::new());
        owner
            .reconcile_with(
                vec![address],
                || unreachable!(),
                |_, _| async { panic!("an ambiguous address must never be deleted") },
                |_| unreachable!(),
            )
            .await
            .unwrap();
        assert_eq!(owner.actual(), &[address]);
    }
}
