//! Reconcile Windows virtual adapter routes by the kernel's prefix and next-hop key.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rusttier::ManagedIpRoute;
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, ERROR_SUCCESS,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CreateIpForwardEntry2, DeleteIpForwardEntry2, GetIpForwardEntry2, InitializeIpForwardEntry,
    MIB_IPFORWARD_ROW2, SetIpForwardEntry2,
};
use windows_sys::Win32::Networking::WinSock::MIB_IPPROTO_NETMGMT;

use super::{check, sockaddr};

pub(super) struct Routes {
    table: IpHelper,
    entries: Vec<Entry>,
}

#[derive(Clone, Copy)]
struct Entry {
    route: ManagedIpRoute,
    owned: bool,
}

impl Routes {
    pub(super) fn new(index: u32) -> Self {
        Self {
            table: IpHelper(index),
            entries: Vec::new(),
        }
    }

    pub(super) fn reconcile(&mut self, desired: &[ManagedIpRoute]) -> (Vec<ManagedIpRoute>, bool) {
        reconcile(&mut self.table, &mut self.entries, desired)
    }
}

impl Drop for Routes {
    fn drop(&mut self) {
        for entry in self.entries.iter().rev().filter(|entry| entry.owned) {
            if let Err(error) = self.table.delete(entry.route) {
                eprintln!(
                    "could not withdraw Wintun route {}: {error}",
                    entry.route.target
                );
            }
        }
    }
}

trait Table {
    fn metric(&mut self, route: ManagedIpRoute) -> io::Result<Option<u32>>;
    fn add(&mut self, route: ManagedIpRoute) -> io::Result<bool>;
    fn update(&mut self, route: ManagedIpRoute) -> io::Result<()>;
    fn delete(&mut self, route: ManagedIpRoute) -> io::Result<()>;
}

fn same_key(left: ManagedIpRoute, right: ManagedIpRoute) -> bool {
    left.target == right.target && left.gateway == right.gateway
}

fn reconcile(
    table: &mut impl Table,
    entries: &mut Vec<Entry>,
    desired: &[ManagedIpRoute],
) -> (Vec<ManagedIpRoute>, bool) {
    let mut complete = true;
    entries.retain_mut(|entry| match table.metric(entry.route) {
        Ok(Some(metric)) => {
            entry.route.metric = metric;
            true
        }
        Ok(None) => false,
        Err(error) => {
            eprintln!(
                "could not read Wintun route {}: {error}",
                entry.route.target
            );
            complete = false;
            true
        }
    });

    for &route in desired {
        if let Some(existing) = entries
            .iter_mut()
            .find(|entry| same_key(entry.route, route))
        {
            if existing.owned && existing.route.metric != route.metric {
                match table.update(route) {
                    Ok(()) => existing.route.metric = route.metric,
                    Err(error) => {
                        eprintln!(
                            "could not change Wintun route {} metric: {error}",
                            route.target
                        );
                        complete = false;
                    }
                }
            }
            continue;
        }
        let installed = table.add(route).and_then(|owned| {
            let metric = if owned {
                Some(route.metric)
            } else {
                table.metric(route)?
            };
            Ok(metric.map(|metric| Entry {
                owned,
                route: ManagedIpRoute { metric, ..route },
            }))
        });
        match installed {
            Ok(Some(entry)) => entries.push(entry),
            Ok(None) => complete = false,
            Err(error) => {
                eprintln!("could not install Wintun route {}: {error}", route.target);
                complete = false;
            }
        }
    }

    // Delete every obsolete key once its replacement exists. Retain an owned
    // row after a failed delete so the next pass can retry it. Borrowed rows
    // for an unchanged prefix remain visible for data-plane metric selection.
    entries.sort_by_key(|entry| entry.route.gateway.is_none());
    entries.retain(|entry| {
        let Some(wanted) = desired
            .iter()
            .find(|route| route.target == entry.route.target)
        else {
            return withdraw(table, entry, &mut complete);
        };
        if same_key(*wanted, entry.route) || !entry.owned {
            return true;
        }
        // If an add failed, a later retry must leave this prefix operational.
        if !table.metric(*wanted).is_ok_and(|metric| metric.is_some()) {
            complete = false;
            return true;
        }
        withdraw(table, entry, &mut complete)
    });

    let mut effective: Vec<_> = desired
        .iter()
        .filter_map(|route| {
            entries
                .iter()
                .filter(|entry| entry.route.target == route.target)
                .min_by_key(|entry| (entry.route.metric, entry.route.gateway))
                .map(|entry| entry.route)
        })
        .collect();
    effective.sort_by_key(|route| std::cmp::Reverse(route.target.prefix_len()));
    (effective, complete)
}

fn withdraw(table: &mut impl Table, entry: &Entry, complete: &mut bool) -> bool {
    if !entry.owned {
        return false;
    }
    if let Err(error) = table.delete(entry.route) {
        eprintln!(
            "could not withdraw Wintun route {}: {error}",
            entry.route.target
        );
        *complete = false;
        return true;
    }
    false
}

struct IpHelper(u32);

impl IpHelper {
    fn row(&self, route: ManagedIpRoute) -> MIB_IPFORWARD_ROW2 {
        let mut row = MIB_IPFORWARD_ROW2::default();
        // SAFETY: IP Helper sets the defaults of the writable route row.
        unsafe { InitializeIpForwardEntry(&raw mut row) };
        row.InterfaceIndex = self.0;
        row.DestinationPrefix.Prefix = sockaddr(route.target.network());
        row.DestinationPrefix.PrefixLength = route.target.prefix_len();
        row.NextHop = sockaddr(route.gateway.unwrap_or(match route.target.addr() {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        }));
        row.Protocol = MIB_IPPROTO_NETMGMT;
        row.Metric = route.metric;
        row
    }
}

impl Table for IpHelper {
    fn metric(&mut self, route: ManagedIpRoute) -> io::Result<Option<u32>> {
        let mut row = self.row(route);
        // SAFETY: The initialized row supplies an interface, prefix and next hop.
        match unsafe { GetIpForwardEntry2(&raw mut row) } {
            ERROR_SUCCESS => Ok(Some(row.Metric)),
            ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND => Ok(None),
            status => Err(io::Error::from_raw_os_error(status as i32)),
        }
    }

    fn add(&mut self, route: ManagedIpRoute) -> io::Result<bool> {
        let row = self.row(route);
        // SAFETY: The initialized row supplies an interface, prefix and next hop.
        match unsafe { CreateIpForwardEntry2(&raw const row) } {
            ERROR_OBJECT_ALREADY_EXISTS => Ok(false),
            status => check(status).map(|()| true),
        }
    }

    fn update(&mut self, route: ManagedIpRoute) -> io::Result<()> {
        let mut row = self.row(route);
        // SAFETY: Read the existing row to preserve attributes other than metric.
        check(unsafe { GetIpForwardEntry2(&raw mut row) })?;
        row.Metric = route.metric;
        // SAFETY: The key returned by IP Helper is unchanged.
        check(unsafe { SetIpForwardEntry2(&raw const row) })
    }

    fn delete(&mut self, route: ManagedIpRoute) -> io::Result<()> {
        let row = self.row(route);
        // SAFETY: The row key identifies an entry created on our adapter.
        match unsafe { DeleteIpForwardEntry2(&raw const row) } {
            ERROR_FILE_NOT_FOUND | ERROR_NOT_FOUND => Ok(()),
            status => check(status),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct FakeTable {
        rows: Vec<ManagedIpRoute>,
        delete_fails: bool,
    }

    impl Table for FakeTable {
        fn metric(&mut self, route: ManagedIpRoute) -> io::Result<Option<u32>> {
            Ok(self
                .rows
                .iter()
                .find(|row| same_key(**row, route))
                .map(|row| row.metric))
        }
        fn add(&mut self, route: ManagedIpRoute) -> io::Result<bool> {
            if self.metric(route)?.is_some() {
                return Ok(false);
            }
            self.rows.push(route);
            Ok(true)
        }
        fn update(&mut self, route: ManagedIpRoute) -> io::Result<()> {
            self.rows
                .iter_mut()
                .find(|row| same_key(**row, route))
                .unwrap()
                .metric = route.metric;
            Ok(())
        }
        fn delete(&mut self, route: ManagedIpRoute) -> io::Result<()> {
            if self.delete_fails {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            self.rows.retain(|row| !same_key(*row, route));
            Ok(())
        }
    }

    #[test]
    fn successive_gateway_changes_retry_every_owned_row_and_keep_borrowed_rows() {
        let target = "192.168.0.0/24".parse().unwrap();
        let make = |host, metric| ManagedIpRoute {
            target,
            gateway: Some(Ipv4Addr::new(10, 0, 0, host).into()),
            metric,
        };
        let admin = make(9, 150);
        let mut table = FakeTable {
            rows: vec![admin],
            ..Default::default()
        };
        let mut entries = Vec::new();
        let [first, second, third] = [make(1, 10), make(2, 5), make(3, 30)];
        assert_eq!(
            reconcile(&mut table, &mut entries, &[admin]),
            (vec![admin], true)
        );
        assert_eq!(
            reconcile(&mut table, &mut entries, &[first]),
            (vec![first], true)
        );
        table.delete_fails = true;
        for _ in 0..2 {
            assert_eq!(
                reconcile(&mut table, &mut entries, &[second]),
                (vec![second], false)
            );
            assert_eq!(entries.len(), 3);
            assert_eq!(table.rows.len(), 3);
        }
        table.delete_fails = false;
        assert_eq!(
            reconcile(&mut table, &mut entries, &[third]),
            (vec![third], true)
        );
        assert_eq!(table.rows, [admin, third]);
        assert_eq!(
            reconcile(&mut table, &mut entries, &[third]),
            (vec![third], true)
        );
        assert_eq!(reconcile(&mut table, &mut entries, &[]), (vec![], true));
        assert_eq!(table.rows, [admin]);
    }
}
