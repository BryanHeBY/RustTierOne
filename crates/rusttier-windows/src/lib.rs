//! Attach an authorized RustTier network to a Windows Wintun interface.

#![cfg(windows)]
#![warn(missing_docs)]

mod device;
mod dns;
pub mod socket;
mod tap;

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use rusttier::{
    AddressPrefix, IpPort, ManagedIpPlan, ManagedIpRoute, ManagedIpSchedule, NetworkConfig,
};
use tokio::{select, sync::watch};

use device::Adapter;
pub use dns::DnsRule;
pub use tap::serve_ethernet_tap;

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

/// Forward packets through a Wintun adapter while the network is authorized.
///
/// Pass the path to the official Wintun DLL for this executable's architecture.
/// The adapter and its routes are retired on authorization loss, leave,
/// shutdown, or cancellation. The controller's default routes are excluded
/// so the node's underlay can continue to use the physical network. Open the
/// port with `NodeHandle::ip_port_with_local_addresses` and an empty address list
/// so neighbor discovery starts only after Wintun accepts the addresses.
pub async fn serve_tun(port: IpPort, wintun_dll: &Path, allow_global: bool) -> io::Result<()> {
    let (_policy, updates) = watch::channel(TunPolicy {
        allow_managed: true,
        allow_global,
        allow_default: false,
        allowed_prefixes: Vec::new(),
    });
    serve_managed_tun(port, wintun_dll, updates, watch::channel(None).0).await
}

/// Run a Wintun interface with live host policy and interface status reporting.
///
/// Use a separate instance per network. The adapter is present only while the
/// node is authorized. Closing the policy sender stops the adapter. The status
/// is cleared when the adapter is dropped, including when the task is cancelled.
pub async fn serve_managed_tun(
    mut port: IpPort,
    wintun_dll: &Path,
    mut policy: watch::Receiver<TunPolicy>,
    status: watch::Sender<Option<InterfaceState>>,
) -> io::Result<()> {
    let status = PublishedInterface(status);
    port.set_local_addresses(Some(Vec::new())).await?;
    let mut config = port.configuration();
    let sender = port.sender();
    let mut active: Option<Adapter> = None;
    let mut schedule = ManagedIpSchedule::default();
    let mut published = Vec::new();
    loop {
        let plan = {
            let policy = policy.borrow_and_update();
            config
                .borrow_and_update()
                .as_ref()
                .and_then(|config| policy.plan(config))
        };
        if schedule.should_apply(&plan) {
            let desired_addresses = plan
                .as_ref()
                .map(ManagedIpPlan::neighbor_addresses)
                .unwrap_or_default();
            let retained: Vec<_> = published
                .iter()
                .filter(|address| desired_addresses.contains(address))
                .copied()
                .collect();
            if retained != published {
                if let Err(error) = sender.set_local_addresses(Some(retained.clone())).await {
                    if error.kind() == io::ErrorKind::BrokenPipe {
                        return Ok(());
                    }
                    return Err(error);
                }
                published = retained;
            }
            if let Some(plan) = &plan {
                if active.is_none() {
                    let adapter = Adapter::open(wintun_dll, plan.mtu)?;
                    status.update(Some(adapter.state()));
                    active = Some(adapter);
                }
                let adapter = active.as_mut().expect("authorized adapter");
                let complete = adapter.apply(plan);
                status.update(Some(adapter.state()));
                schedule.finish(complete);
                let installed: Vec<_> = adapter
                    .applied
                    .neighbor_addresses()
                    .into_iter()
                    .filter(|address| desired_addresses.contains(address))
                    .collect();
                if installed != published {
                    if let Err(error) = sender.set_local_addresses(Some(installed.clone())).await {
                        if error.kind() == io::ErrorKind::BrokenPipe {
                            return Ok(());
                        }
                        return Err(error);
                    }
                    published = installed;
                }
            } else {
                drop(active.take());
                status.update(None);
            }
        }
        let updated = async {
            select! {
                changed = config.changed() => changed,
                changed = policy.changed() => changed,
            }
        };
        let Some(adapter) = &active else {
            if updated.await.is_err() {
                return Ok(());
            }
            continue;
        };
        // Keep the pending receive across overlay writes. Wintun only needs a
        // blocking readiness wait if its ring has no packet ready.
        let read = read_packet(&adapter.device, vec![0; u16::MAX as usize]);
        tokio::pin!(read, updated);
        loop {
            select! {
                () = schedule.due() => break,
                changed = &mut updated => {
                    if changed.is_err() {
                        return Ok(());
                    }
                    break;
                }
                received = &mut read => {
                    let (buffer, size) = received?;
                    let packet = &buffer[..size];
                    match sender.enqueue(packet.to_vec(), adapter.applied.gateway(packet)) {
                        Ok(()) => {}
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => return Ok(()),
                        Err(error) => return Err(error),
                    }
                    read.set(read_packet(&adapter.device, buffer));
                }
                received = port.receive_guarded() => {
                    let Some(packet) = received else { return Ok(()) };
                    if packet.is_deliverable() {
                        match adapter.device.try_send(packet.packet()) {
                            Ok(size) if size == packet.packet().len() => {}
                            Ok(_) => return Err(io::ErrorKind::WriteZero.into()),
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                            Err(error) => return Err(error),
                        }
                    }
                }
            }
        }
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

async fn read_packet(
    device: &tun_rs::AsyncDevice,
    mut buffer: Vec<u8>,
) -> io::Result<(Vec<u8>, usize)> {
    let size = device.recv(&mut buffer).await?;
    Ok((buffer, size))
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
