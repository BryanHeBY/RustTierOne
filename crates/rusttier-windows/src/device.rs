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
    MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW, SetIpInterfaceEntry,
};
use windows_sys::Win32::Networking::WinSock::{
    ADDRESS_FAMILY, AF_INET, AF_INET6, IpDadStatePreferred, MIB_IPPROTO_NETMGMT, SOCKADDR_INET,
};

use rusttier::{ManagedIpPlan, ManagedIpRoute};

pub(crate) struct Adapter {
    // Drop the route rows before closing the virtual interface.
    _routes: Routes,
    device: AsyncDevice,
}

impl Adapter {
    pub(crate) fn open(wintun_dll: &Path, plan: &ManagedIpPlan) -> io::Result<Self> {
        let dll = wintun_dll.canonicalize()?;
        let dll = dll.to_str().ok_or(io::ErrorKind::InvalidInput)?;
        // With no requested name tun-rs selects an unused Wintun adapter.
        let device = DeviceBuilder::new()
            .description("RustTier")
            .wintun_file(dll.to_owned())
            .layer(Layer::L3)
            .mtu(plan.mtu)
            .build_async()?;
        let index = device.if_index()?;
        for family in [AF_INET, AF_INET6] {
            if plan
                .addresses
                .iter()
                .any(|address| family_of(address.addr()) == family)
            {
                prepare_family(index, family)?;
            }
        }
        for &address in &plan.addresses {
            add_address(index, address)?;
        }
        let mut routes = Routes(Vec::new());
        for &route in &plan.routes {
            routes.add(index, route)?;
        }
        Ok(Self {
            _routes: routes,
            device,
        })
    }

    pub(crate) fn device(&self) -> &AsyncDevice {
        &self.device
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

struct Routes(Vec<MIB_IPFORWARD_ROW2>);

impl Routes {
    fn add(&mut self, index: u32, route: ManagedIpRoute) -> io::Result<()> {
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
        if status == ERROR_OBJECT_ALREADY_EXISTS {
            return Ok(());
        }
        check(status)?;
        self.0.push(row);
        Ok(())
    }
}

impl Drop for Routes {
    fn drop(&mut self) {
        for row in self.0.drain(..).rev() {
            // SAFETY: This initialized row was successfully installed by this adapter.
            let status = unsafe { DeleteIpForwardEntry2(&raw const row) };
            if !matches!(status, ERROR_SUCCESS | ERROR_NOT_FOUND) {
                eprintln!(
                    "could not withdraw Wintun route: {}",
                    io::Error::from_raw_os_error(status as i32)
                );
            }
        }
    }
}

fn check(status: u32) -> io::Result<()> {
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}
