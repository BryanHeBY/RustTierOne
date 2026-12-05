//! Drive the layer-three Wintun session and publish installed neighbor addresses.

use std::io;
use std::path::Path;

use rusttier::{IpPort, ManagedIpPlan, ManagedIpSchedule};
use tokio::{select, sync::watch};

use crate::device::Adapter;
use crate::{InterfaceState, PublishedInterface, TunPolicy};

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
                    let adapter = Adapter::open_wintun(wintun_dll, plan.mtu)?;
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
                        adapter.write_packet(packet.packet())?;
                    }
                }
            }
        }
    }
}

async fn read_packet(
    device: &tun_rs::AsyncDevice,
    mut buffer: Vec<u8>,
) -> io::Result<(Vec<u8>, usize)> {
    let size = device.recv(&mut buffer).await?;
    Ok((buffer, size))
}
