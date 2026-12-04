//! Own a Wintun device and the IP Helper rows installed for its lifetime.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use ipnet::IpNet;
use tun_rs::{AsyncDevice, DeviceBuilder, Layer};
use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, ERROR_SUCCESS};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CreateIpForwardEntry2, CreateUnicastIpAddressEntry, DeleteIpForwardEntry2, GetIpInterfaceEntry,
    InitializeIpForwardEntry, InitializeUnicastIpAddressEntry, MIB_IPFORWARD_ROW2,
    MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW, SetIpForwardEntry2, SetIpInterfaceEntry,
};
use windows_sys::Win32::Networking::WinSock::{
    ADDRESS_FAMILY, AF_INET, AF_INET6, IpDadStatePreferred, MIB_IPPROTO_NETMGMT, SOCKADDR_INET,
};

use rusttier::{ManagedIpPlan, ManagedIpRoute};

pub(crate) struct Adapter {
    // Withdraw exact IP Helper rows before closing the virtual interface.
    routes: Routes,
    pub(crate) device: AsyncDevice,
    pub(crate) applied: ManagedIpPlan,
    index: u32,
}

impl Adapter {
    pub(crate) fn open(wintun_dll: &Path, mtu: u16) -> io::Result<Self> {
        let dll = wintun_dll.canonicalize()?;
        let dll = dll.to_str().ok_or(io::ErrorKind::InvalidInput)?;
        // With no requested name tun-rs selects an unused Wintun adapter.
        let device = DeviceBuilder::new()
            .description("RustTier")
            .wintun_file(dll.to_owned())
            .layer(Layer::L3)
            .mtu(mtu)
            .build_async()?;
        Ok(Self {
            index: device.if_index()?,
            routes: Routes(Vec::new()),
            device,
            applied: ManagedIpPlan {
                mtu,
                addresses: Vec::new(),
                routes: Vec::new(),
            },
        })
    }

    pub(crate) fn apply(&mut self, plan: &ManagedIpPlan) {
        if self.applied.mtu != plan.mtu {
            match self.device.set_mtu(plan.mtu).and_then(|()| {
                if let Err(error) = self.device.set_mtu_v6(plan.mtu) {
                    let _ = self.device.set_mtu(self.applied.mtu);
                    return Err(error);
                }
                Ok(())
            }) {
                Ok(()) => self.applied.mtu = plan.mtu,
                Err(error) => eprintln!("could not set Wintun MTU {}: {error}", plan.mtu),
            }
        }
        self.applied.addresses.retain(|address| {
            if plan.addresses.contains(address) {
                return true;
            }
            if let Err(error) = self.device.remove_address(address.addr()) {
                eprintln!("could not remove Wintun address {address}: {error}");
                return true;
            }
            false
        });
        for family in [AF_INET, AF_INET6] {
            let mut pending = plan
                .addresses
                .iter()
                .copied()
                .filter(|address| {
                    family_of(address.addr()) == family && !self.applied.addresses.contains(address)
                })
                .peekable();
            if pending.peek().is_none() {
                continue;
            }
            if let Err(error) = prepare_family(self.index, family) {
                eprintln!("could not prepare Wintun address family {family}: {error}");
                continue;
            }
            let installed: Vec<_> = pending
                .filter(|address| match add_address(self.index, *address) {
                    Ok(()) => true,
                    Err(error) => {
                        eprintln!("could not assign Wintun address {address}: {error}");
                        false
                    }
                })
                .collect();
            self.applied.addresses.extend(installed);
        }
        self.applied.addresses.sort_unstable();

        let desired: Vec<_> = plan
            .installation_routes()
            .into_iter()
            .filter(|route| {
                self.applied.addresses.iter().any(|address| {
                    plan.addresses.contains(address)
                        && address.addr().is_ipv4() == route.target.addr().is_ipv4()
                })
            })
            .collect();
        self.routes.reconcile(self.index, &desired);
        // Preserve longest-prefix selection after installing link routes first.
        self.applied.routes = plan
            .routes
            .iter()
            .filter_map(|route| {
                self.routes
                    .0
                    .iter()
                    .find(|entry| entry.route.target == route.target)
                    .map(|entry| entry.route)
            })
            .collect();
        self.applied.routes.dedup();
    }
}

fn family_of(address: IpAddr) -> ADDRESS_FAMILY {
    if address.is_ipv4() { AF_INET } else { AF_INET6 }
}

fn sockaddr(address: IpAddr) -> SOCKADDR_INET {
    let mut result = SOCKADDR_INET::default();
    match address {
        IpAddr::V4(address) => {
            result.Ipv4.sin_family = AF_INET;
            result.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(address.octets());
        }
        IpAddr::V6(address) => {
            result.Ipv6.sin6_family = AF_INET6;
            result.Ipv6.sin6_addr.u.Byte = address.octets();
        }
    }
    result
}

fn prepare_family(index: u32, family: ADDRESS_FAMILY) -> io::Result<()> {
    let mut row = MIB_IPINTERFACE_ROW {
        Family: family,
        InterfaceIndex: index,
        ..Default::default()
    };
    // SAFETY: IP Helper writes the interface identified by index and family.
    check(unsafe { GetIpInterfaceEntry(&raw mut row) })?;
    // This newly created overlay interface gets distinct controller assignments.
    row.DadTransmits = 0;
    row.SitePrefixLength = 0;
    // SAFETY: The row is initialized by GetIpInterfaceEntry above.
    check(unsafe { SetIpInterfaceEntry(&raw mut row) })
}

fn add_address(index: u32, network: IpNet) -> io::Result<()> {
    let mut row = MIB_UNICASTIPADDRESS_ROW::default();
    // SAFETY: IP Helper initializes the address row in place.
    unsafe { InitializeUnicastIpAddressEntry(&raw mut row) };
    row.InterfaceIndex = index;
    row.Address = sockaddr(network.addr());
    row.OnLinkPrefixLength = network.prefix_len();
    row.DadState = IpDadStatePreferred;
    row.ValidLifetime = u32::MAX;
    row.PreferredLifetime = u32::MAX;
    // SAFETY: All input fields of the address row are initialized.
    check(unsafe { CreateUnicastIpAddressEntry(&raw const row) })
}

struct Routes(Vec<Entry>);

struct Entry {
    row: MIB_IPFORWARD_ROW2,
    route: ManagedIpRoute,
    owned: bool,
}

impl Routes {
    fn reconcile(&mut self, index: u32, desired: &[ManagedIpRoute]) {
        for entry in std::mem::take(&mut self.0).into_iter().rev() {
            if desired
                .iter()
                .any(|route| route.target == entry.route.target)
                || !withdraw(&entry)
            {
                self.0.push(entry);
            }
        }
        self.0.reverse();
        for &route in desired {
            let previous = self
                .0
                .iter()
                .position(|entry| entry.route.target == route.target);
            let result = match previous {
                Some(position) if self.0[position].route.gateway == route.gateway => {
                    let entry = &mut self.0[position];
                    if entry.route.metric == route.metric || !entry.owned {
                        continue;
                    }
                    let mut row = entry.row;
                    row.Metric = route.metric;
                    // SAFETY: The input has the same route key and a new metric.
                    check(unsafe { SetIpForwardEntry2(&raw const row) }).map(|()| {
                        entry.row = row;
                        entry.route = route;
                    })
                }
                Some(position) => create_route(index, route).map(|entry| {
                    // Windows keys route rows by interface, prefix and next hop,
                    // so the replacement can be installed before removing the old row.
                    if withdraw(&self.0[position]) {
                        self.0[position] = entry;
                    } else if !withdraw(&entry) {
                        self.0.push(entry);
                    }
                }),
                None => create_route(index, route).map(|entry| self.0.push(entry)),
            };
            if let Err(error) = result {
                eprintln!(
                    "could not install Wintun route {} via {:?}: {error}",
                    route.target, route.gateway
                );
            }
        }
        self.0.sort_by_key(|entry| entry.route.gateway.is_some());
    }
}

impl Drop for Routes {
    fn drop(&mut self) {
        for entry in self.0.iter().rev() {
            withdraw(entry);
        }
    }
}

fn create_route(index: u32, route: ManagedIpRoute) -> io::Result<Entry> {
    let mut row = MIB_IPFORWARD_ROW2::default();
    // SAFETY: IP Helper sets defaults in the writable route row.
    unsafe { InitializeIpForwardEntry(&raw mut row) };
    row.InterfaceIndex = index;
    row.DestinationPrefix.Prefix = sockaddr(route.target.network());
    row.DestinationPrefix.PrefixLength = route.target.prefix_len();
    row.NextHop = sockaddr(route.gateway.unwrap_or(match route.target.addr() {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    }));
    row.Protocol = MIB_IPPROTO_NETMGMT;
    row.Metric = route.metric;
    // SAFETY: The row supplies the selected interface, prefix and next hop.
    let status = unsafe { CreateIpForwardEntry2(&raw const row) };
    if status != ERROR_OBJECT_ALREADY_EXISTS {
        check(status)?;
    }
    Ok(Entry {
        row,
        route,
        owned: status == ERROR_SUCCESS,
    })
}

fn withdraw(entry: &Entry) -> bool {
    if !entry.owned {
        return true;
    }
    // SAFETY: This initialized row was successfully installed by this adapter.
    let status = unsafe { DeleteIpForwardEntry2(&raw const entry.row) };
    if matches!(status, ERROR_SUCCESS | ERROR_NOT_FOUND) {
        return true;
    }
    eprintln!(
        "could not withdraw Wintun route {}: {}",
        entry.route.target,
        io::Error::from_raw_os_error(status as i32)
    );
    false
}

fn check(status: u32) -> io::Result<()> {
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}
