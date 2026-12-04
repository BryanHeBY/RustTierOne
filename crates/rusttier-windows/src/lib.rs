//! Attach an authorized RustTier network to a Windows Wintun interface.

#![cfg(windows)]
#![warn(missing_docs)]

mod device;

use std::io;
use std::path::Path;

use rusttier::{IpPort, ManagedIpPlan, ManagedIpSchedule};
use tokio::select;

use device::Adapter;

/// Forward packets through a Wintun adapter while the network is authorized.
///
/// Pass the path to the official Wintun DLL for this executable's architecture.
/// The adapter and its routes are retired on authorization loss, leave,
/// shutdown, or cancellation. The controller's default routes are excluded
/// so the node's underlay can continue to use the physical network. Open the
/// port with `NodeHandle::ip_port_with_local_addresses` and an empty address list
/// so neighbor discovery starts only after Wintun accepts the addresses.
pub async fn serve_tun(mut port: IpPort, wintun_dll: &Path, allow_global: bool) -> io::Result<()> {
    port.set_local_addresses(Some(Vec::new())).await?;
    let mut config = port.configuration();
    let sender = port.sender();
    let mut active: Option<Adapter> = None;
    let mut schedule = ManagedIpSchedule::default();
    let mut published = Vec::new();
    loop {
        let plan = config
            .borrow_and_update()
            .as_ref()
            .and_then(|config| ManagedIpPlan::from_config(config, allow_global));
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
                    active = Some(Adapter::open(wintun_dll, plan.mtu)?);
                }
                let adapter = active.as_mut().expect("authorized adapter");
                let complete = adapter.apply(plan);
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
            }
        }
        let Some(adapter) = &active else {
            if config.changed().await.is_err() {
                return Ok(());
            }
            continue;
        };
        // Keep the pending receive across overlay writes. Wintun only needs a
        // blocking readiness wait if its ring has no packet ready.
        let read = read_packet(&adapter.device, vec![0; u16::MAX as usize]);
        tokio::pin!(read);
        loop {
            select! {
                () = schedule.due() => break,
                changed = config.changed() => {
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

async fn read_packet(
    device: &tun_rs::AsyncDevice,
    mut buffer: Vec<u8>,
) -> io::Result<(Vec<u8>, usize)> {
    let size = device.recv(&mut buffer).await?;
    Ok((buffer, size))
}
