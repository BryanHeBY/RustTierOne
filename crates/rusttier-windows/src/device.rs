//! Own a Windows virtual adapter and the IP Helper rows installed for its lifetime.

mod routes;

use std::collections::BTreeSet;
use std::io;
use std::net::IpAddr;
use std::path::Path;

use ipnet::IpNet;
use tun_rs::{AsyncDevice, DeviceBuilder, Layer};
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CreateUnicastIpAddressEntry, GetIpInterfaceEntry, GetUnicastIpAddressEntry,
    InitializeUnicastIpAddressEntry, MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW,
    SetIpInterfaceEntry,
};
use windows_sys::Win32::Networking::WinSock::{
    ADDRESS_FAMILY, AF_INET, AF_INET6, IpDadStatePreferred, SOCKADDR_INET,
};

use rusttier::ManagedIpPlan;

use crate::InterfaceState;
use routes::Routes;

pub(crate) async fn read_packet(
    device: &AsyncDevice,
    mut buffer: Vec<u8>,
) -> io::Result<(Vec<u8>, usize)> {
    let size = device.recv(&mut buffer).await?;
    Ok((buffer, size))
}

pub(crate) struct Adapter {
    // Withdraw exact IP Helper rows before closing the virtual interface.
    routes: Routes,
    pub(crate) device: AsyncDevice,
    pub(crate) applied: ManagedIpPlan,
    index: u32,
    name: String,
    address_keys: BTreeSet<IpAddr>,
}

impl Adapter {
    pub(crate) fn open_wintun(wintun_dll: &Path, mtu: u16) -> io::Result<Self> {
        let dll = wintun_dll.canonicalize()?;
        let dll = dll.to_str().ok_or(io::ErrorKind::InvalidInput)?;
        // With no requested name tun-rs selects an unused Wintun adapter.
        let device = DeviceBuilder::new()
            .description("RustTier")
            .wintun_file(dll.to_owned())
            .layer(Layer::L3)
            .mtu(mtu)
            .build_async()?;
        Self::from_device(device, mtu)
    }

    pub(crate) fn open_ethernet(mac: [u8; 6], mtu: u16) -> io::Result<Self> {
        let device = DeviceBuilder::new()
            .layer(Layer::L2)
            .mac_addr(mac)
            .reuse_dev(false)
            .persist(false)
            .mtu(mtu)
            .build_async()?;
        Self::from_device(device, mtu)
    }

    fn from_device(device: AsyncDevice, mtu: u16) -> io::Result<Self> {
        let index = device.if_index()?;
        let name = device.name()?;
        Ok(Self {
            index,
            name,
            address_keys: BTreeSet::new(),
            routes: Routes::new(index),
            device,
            applied: ManagedIpPlan {
                mtu,
                addresses: Vec::new(),
                routes: Vec::new(),
            },
        })
    }

    pub(crate) fn index(&self) -> u32 {
        self.index
    }

    pub(crate) fn state(&self) -> InterfaceState {
        InterfaceState {
            index: self.index,
            name: self.name.clone(),
            addresses: self.applied.neighbor_addresses(),
        }
    }

    pub(crate) fn write_packet(&self, packet: &[u8]) -> io::Result<()> {
        match self.device.try_send(packet) {
            Ok(size) if size == packet.len() => Ok(()),
            Ok(_) => Err(io::ErrorKind::WriteZero.into()),
            // Full adapter queues drop whole packets while keeping the session live.
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(()),
            Err(error) => Err(error),
        }
    }

    pub(crate) fn apply(&mut self, plan: &ManagedIpPlan) -> bool {
        let mut complete = self.update_mtu(plan.mtu);
        self.address_keys
            .extend(plan.addresses.iter().map(IpNet::addr));
        self.applied.addresses.clear();
        for address in std::mem::take(&mut self.address_keys) {
            let desired = plan
                .addresses
                .iter()
                .copied()
                .find(|prefix| prefix.addr() == address);
            match reconcile_address(&self.device, self.index, address, desired) {
                Ok(Some(confirmed)) => {
                    self.address_keys.insert(address);
                    self.applied.addresses.push(confirmed);
                }
                Ok(None) => {}
                Err(error) => {
                    eprintln!(
                        "could not reconcile address {address} on {}: {error}",
                        self.name
                    );
                    self.address_keys.insert(address);
                    complete = false;
                }
            }
        }
        self.applied.addresses.sort_unstable();
        let wanted = plan.installation_routes_for(&self.applied.addresses);
        let (routes, routes_complete) = self.routes.reconcile(&wanted);
        self.applied.routes = routes;
        complete && routes_complete && self.applied.addresses == plan.addresses
    }

    fn update_mtu(&mut self, desired: u16) -> bool {
        let ipv4 = self.device.mtu().and_then(|mtu| {
            if mtu == desired {
                Ok(())
            } else {
                self.device.set_mtu(desired)
            }
        });
        let ipv6 = self.device.mtu_v6().and_then(|mtu| {
            if mtu == desired {
                Ok(())
            } else {
                self.device.set_mtu_v6(desired)
            }
        });
        if let Err(error) = ipv4.and(ipv6) {
            eprintln!("could not set MTU {desired} on {}: {error}", self.name);
            return false;
        }
        self.applied.mtu = desired;
        true
    }
}

/// Read IP Helper before modifying a previously installed address. A failed
/// query or transition keeps the key for a retry and withholds the neighbor.
fn reconcile_address(
    device: &AsyncDevice,
    index: u32,
    address: IpAddr,
    desired: Option<IpNet>,
) -> io::Result<Option<IpNet>> {
    let mut row = MIB_UNICASTIPADDRESS_ROW {
        Address: sockaddr(address),
        InterfaceIndex: index,
        ..Default::default()
    };
    // SAFETY: The initialized row contains an interface and address key.
    let status = unsafe { GetUnicastIpAddressEntry(&raw mut row) };
    let present = match status {
        ERROR_SUCCESS => {
            Some(IpNet::new(address, row.OnLinkPrefixLength).map_err(io::Error::other)?)
        }
        ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND => None,
        _ => return Err(io::Error::from_raw_os_error(status as i32)),
    };
    if present == desired {
        return Ok(present);
    }
    if present.is_some() {
        device.remove_address(address)?;
    }
    if let Some(desired) = desired {
        prepare_family(index, family_of(address))?;
        add_address(index, desired)?;
    }
    Ok(desired)
}

fn family_of(address: IpAddr) -> ADDRESS_FAMILY {
    if address.is_ipv4() { AF_INET } else { AF_INET6 }
}

pub(crate) fn sockaddr(address: IpAddr) -> SOCKADDR_INET {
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

fn check(status: u32) -> io::Result<()> {
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}
