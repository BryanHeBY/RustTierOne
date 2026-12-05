//! Attach an authorized RustTier network to a macOS utun interface.

#![cfg(target_os = "macos")]
#![warn(missing_docs)]

mod device;

use std::io;

use ipnet::IpNet;
use rusttier::{IpPort, ManagedIpPlan, ManagedIpSchedule, NetworkConfig};
use tokio::select;
use tokio::sync::watch;

use device::{Adapter, Applied};

/// Forward IP packets through utun while the network is authorized.
///
/// The caller needs permission to configure utun and routes. The adapter
/// and associated routes are retired on authorization loss, leave or shutdown.
/// Controller default routes are excluded to preserve the underlay. Open the
/// port with `NodeHandle::ip_port_with_local_addresses` and an empty address list
/// so it can start answering neighbors only after utun accepts the addresses.
pub async fn serve_tun(port: IpPort, allow_global: bool) -> io::Result<()> {
    let (_policy, changes) = watch::channel(TunPolicy {
        allow_global,
        ..TunPolicy::default()
    });
    let (status, _) = watch::channel(None);
    drive_tun(port, changes, &status, true).await
}

/// Managed address and route permissions for an utun network.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TunPolicy {
    /// Allow the controller to configure overlay addresses and routes.
    pub allow_managed: bool,
    /// Admit globally scoped addresses and destinations.
    pub allow_global: bool,
    /// Admit controller default routes when the physical sockets are pinned.
    pub allow_default: bool,
    /// Restrict controller addresses and routes to these prefixes when nonempty.
    pub allowed_prefixes: Vec<IpNet>,
}

impl Default for TunPolicy {
    fn default() -> Self {
        Self {
            allow_managed: true,
            allow_global: false,
            allow_default: false,
            allowed_prefixes: Vec::new(),
        }
    }
}

impl TunPolicy {
    fn plan(&self, config: &NetworkConfig) -> Option<ManagedIpPlan> {
        if config.status != rusttier::NetworkStatus::Ok {
            return None;
        }
        let mtu = u16::try_from(config.mtu).ok()?;
        let mut plan = self
            .allow_managed
            .then(|| {
                ManagedIpPlan::from_config_with_default_routes(
                    config,
                    self.allow_global,
                    self.allow_default,
                )
            })
            .flatten()
            .unwrap_or_else(|| ManagedIpPlan {
                mtu,
                addresses: Vec::new(),
                routes: Vec::new(),
            });
        if !self.allowed_prefixes.is_empty() {
            let permits =
                |prefix: &IpNet| self.allowed_prefixes.iter().any(|net| net.contains(prefix));
            plan.addresses.retain(permits);
            plan.routes.retain(|route| permits(&route.target));
        }
        Some(plan)
    }
}

/// The kernel interface and addresses currently available to the host.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InterfaceState {
    /// System-assigned interface name.
    pub name: String,
    /// System-assigned interface index.
    pub index: u32,
    /// Addresses confirmed by the kernel.
    pub addresses: Vec<IpNet>,
    /// Managed routes confirmed on the same interface.
    pub routes: Vec<rusttier::ManagedIpRoute>,
}

/// Serve an authorized IP port with live policy changes and interface status.
///
/// Callers must explicitly permit default routes and pin the physical
/// transport to underlay interfaces before doing so.
pub async fn serve_managed_tun(
    port: IpPort,
    policy: watch::Receiver<TunPolicy>,
    status: watch::Sender<Option<InterfaceState>>,
) -> io::Result<()> {
    let _cleanup = ClearInterface(&status);
    drive_tun(port, policy, &status, false).await
}

struct ClearInterface<'a>(&'a watch::Sender<Option<InterfaceState>>);

impl Drop for ClearInterface<'_> {
    fn drop(&mut self) {
        self.0.send_replace(None);
    }
}

async fn drive_tun(
    mut port: IpPort,
    mut policy: watch::Receiver<TunPolicy>,
    status: &watch::Sender<Option<InterfaceState>>,
    require_addresses: bool,
) -> io::Result<()> {
    port.set_local_addresses(Some(Vec::new())).await?;
    let mut config = port.configuration();
    let sender = port.sender();
    let mut active: Option<Adapter> = None;
    let mut schedule = ManagedIpSchedule::default();
    let mut published = Vec::new();
    let mut buffer = vec![0; u16::MAX as usize];
    loop {
        if policy.has_changed().is_err() {
            return Ok(());
        }
        let policy_now = policy.borrow_and_update().clone();
        let plan = config
            .borrow_and_update()
            .as_ref()
            .and_then(|config| policy_now.plan(config))
            .filter(|plan| !require_addresses || !plan.addresses.is_empty());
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
                    active = Some(Adapter::open(plan.mtu)?);
                }
                let mut adapter = active.take().expect("authorized adapter");
                let (adapter, result) = tokio::task::spawn_blocking({
                    let plan = plan.clone();
                    move || {
                        let result = adapter.apply(&plan);
                        (adapter, result)
                    }
                })
                .await
                .map_err(io::Error::other)?;
                active = Some(adapter);
                // A superseding configuration gets the next pass. Never
                // publish addresses produced for a revoked watch revision.
                match (config.has_changed(), policy.has_changed()) {
                    (Err(_), _) | (_, Err(_)) => return Ok(()),
                    (Ok(true), _) | (_, Ok(true)) => {
                        schedule.retry_now();
                        continue;
                    }
                    (Ok(false), Ok(false)) => {}
                }
                if matches!(result, Applied::Retire) {
                    let replacement = match Adapter::open(plan.mtu) {
                        Ok(replacement) => replacement,
                        Err(error) => {
                            eprintln!("could not prepare a replacement utun: {error}");
                            schedule.finish(false);
                            continue;
                        }
                    };
                    // The kernel can safely flush the unscoped routes only by
                    // closing utun, which owns the interface identity.
                    if let Err(error) = sender.set_local_addresses(Some(Vec::new())).await {
                        if error.kind() == io::ErrorKind::BrokenPipe {
                            return Ok(());
                        }
                        return Err(error);
                    }
                    published.clear();
                    status.send_replace(None);
                    drop(active.replace(replacement));
                    schedule.retry_now();
                    continue;
                }
                schedule.finish(matches!(result, Applied::Complete));
                let adapter = active.as_ref().expect("authorized adapter");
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
                let current = InterfaceState {
                    name: adapter.name.clone(),
                    index: adapter.index,
                    addresses: adapter.applied.addresses.clone(),
                    routes: adapter.applied.routes.clone(),
                };
                status.send_if_modified(|previous| {
                    if previous.as_ref() == Some(&current) {
                        return false;
                    }
                    *previous = Some(current);
                    true
                });
            } else {
                drop(active.take());
                status.send_replace(None);
            }
        }
        let Some(adapter) = &active else {
            select! {
                changed = config.changed() => {
                    if changed.is_err() {
                        return Ok(());
                    }
                }
                changed = policy.changed() => {
                    if changed.is_err() {
                        return Ok(());
                    }
                }
            }
            continue;
        };
        loop {
            select! {
                () = schedule.due() => break,
                changed = policy.changed() => {
                    if changed.is_err() {
                        return Ok(());
                    }
                    break;
                }
                changed = config.changed() => {
                    if changed.is_err() {
                        return Ok(());
                    }
                    break;
                }
                received = adapter.device.recv(&mut buffer) => {
                    let packet = &buffer[..received?];
                    match sender.enqueue(packet.to_vec(), adapter.applied.gateway(packet)) {
                        Ok(()) => {}
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => return Ok(()),
                        Err(error) => return Err(error),
                    }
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
