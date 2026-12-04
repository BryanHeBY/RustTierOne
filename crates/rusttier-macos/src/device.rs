//! Own a Darwin utun device and the PF_ROUTE entries associated with it.

use std::io;
use std::net::IpAddr;

use route_manager::{Route, RouteManager};
use rusttier::ManagedIpPlan;
use tun_rs::{AsyncDevice, DeviceBuilder, Layer};

pub(crate) struct Adapter {
    // Withdraw routes while the interface still exists.
    _routes: Routes,
    pub(crate) device: AsyncDevice,
}

impl Adapter {
    pub(crate) fn open(plan: &ManagedIpPlan) -> io::Result<Self> {
        let device = DeviceBuilder::new()
            .layer(Layer::L3)
            .mtu(plan.mtu)
            .associate_route(false)
            .build_async()?;
        let index = device.if_index()?;
        let mut routes = Routes::new()?;
        for address in &plan.addresses {
            let prefix = address.prefix_len();
            match address.addr() {
                IpAddr::V4(addr) => device.add_address_v4(addr, prefix)?,
                IpAddr::V6(addr) => device.add_address_v6(addr, prefix)?,
            }
            routes.add(Route::new(address.network(), prefix).with_if_index(index))?;
        }
        for route in &plan.routes {
            let entry =
                Route::new(route.target.network(), route.target.prefix_len()).with_if_index(index);
            let entry = match route.gateway {
                Some(gateway) => entry.with_gateway(gateway),
                None => entry,
            };
            routes.add(entry)?;
        }
        Ok(Self {
            _routes: routes,
            device,
        })
    }
}

struct Routes {
    manager: RouteManager,
    installed: Vec<Route>,
}

impl Routes {
    fn new() -> io::Result<Self> {
        Ok(Self {
            manager: RouteManager::new()?,
            installed: Vec::new(),
        })
    }

    fn add(&mut self, route: Route) -> io::Result<()> {
        match self.manager.add(&route) {
            Ok(()) => self.installed.push(route),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                if !self
                    .manager
                    .list()?
                    .iter()
                    .any(|entry| same_route(entry, &route))
                {
                    return Err(error);
                }
            }
            Err(error) => return Err(error),
        }
        Ok(())
    }
}

impl Drop for Routes {
    fn drop(&mut self) {
        for route in self.installed.drain(..).rev() {
            match self.manager.delete(&route) {
                Ok(()) => {}
                // Removing an address can withdraw its route first.
                Err(error) if error.raw_os_error() == Some(libc::ESRCH) => {}
                Err(error) => eprintln!("could not withdraw utun route: {error}"),
            }
        }
    }
}

fn same_route(left: &Route, right: &Route) -> bool {
    left.destination() == right.destination()
        && left.prefix() == right.prefix()
        && left.if_index() == right.if_index()
        && left.gateway() == right.gateway()
}
