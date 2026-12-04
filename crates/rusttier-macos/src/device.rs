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
            .build_async()
            .map_err(|error| io::Error::new(error.kind(), format!("create utun: {error}")))?;
        let index = device.if_index()?;
        let mut routes = Routes::new()?;
        for address in &plan.addresses {
            let prefix = address.prefix_len();
            let result = match address.addr() {
                IpAddr::V4(addr) => device.add_address_v4(addr, prefix),
                // Darwin installs the connected IPv6 prefix with the address.
                IpAddr::V6(addr) => device.add_address_v6(addr, prefix),
            };
            result.map_err(|error| {
                io::Error::new(error.kind(), format!("assign {address}: {error}"))
            })?;
            if address.addr().is_ipv4() {
                routes.add(
                    Route::new(address.network(), prefix).with_if_index(index),
                    Some(address.addr()),
                )?;
            }
        }
        for route in &plan.routes {
            if route.gateway.is_none()
                && plan
                    .addresses
                    .iter()
                    .any(|address| address.trunc() == route.target)
            {
                continue;
            }
            let entry =
                Route::new(route.target.network(), route.target.prefix_len()).with_if_index(index);
            let entry = match route.gateway {
                Some(gateway) => entry.with_gateway(gateway),
                None => entry,
            };
            routes.add(entry, None)?;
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

    fn add(&mut self, route: Route, local: Option<IpAddr>) -> io::Result<()> {
        match self.manager.add(&route) {
            Ok(()) => self.installed.push(route),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                if !self
                    .manager
                    .list()?
                    .iter()
                    .any(|entry| same_route(entry, &route, local))
                {
                    return Err(route_error(&route, error));
                }
            }
            Err(error) => return Err(route_error(&route, error)),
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

fn same_route(left: &Route, right: &Route, local: Option<IpAddr>) -> bool {
    left.destination() == right.destination()
        && left.prefix() == right.prefix()
        && left.if_index() == right.if_index()
        // Darwin may advertise an address-created on-link route via its own address.
        && (left.gateway() == right.gateway()
            || (right.gateway().is_none() && left.gateway() == local))
}

fn route_error(route: &Route, error: io::Error) -> io::Error {
    io::Error::new(
        error.kind(),
        format!(
            "install utun route {}/{} via {:?}: {error}",
            route.destination(),
            route.prefix(),
            route.gateway(),
        ),
    )
}
