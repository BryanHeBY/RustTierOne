//! Attach an authorized RustTier network to a macOS utun interface.

#![cfg(target_os = "macos")]
#![warn(missing_docs)]

mod device;

use std::io;

use rusttier::{IpPort, ManagedIpPlan, ManagedIpSchedule};
use tokio::select;

use device::{Adapter, Applied};

/// Forward IP packets through utun while the network is authorized.
///
/// The caller needs permission to configure utun and routes. The adapter
/// and associated routes are retired on authorization loss, leave or shutdown.
/// Controller default routes are excluded to preserve the underlay. Open the
/// port with `NodeHandle::ip_port_with_local_addresses` and an empty address list
/// so it can start answering neighbors only after utun accepts the addresses.
pub async fn serve_tun(mut port: IpPort, allow_global: bool) -> io::Result<()> {
    port.set_local_addresses(Some(Vec::new())).await?;
    let mut config = port.configuration();
    let sender = port.sender();
    let mut active: Option<Adapter> = None;
    let mut schedule = ManagedIpSchedule::default();
    let mut published = Vec::new();
    let mut buffer = vec![0; u16::MAX as usize];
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
                match config.has_changed() {
                    Ok(true) => {
                        schedule.retry_now();
                        continue;
                    }
                    Err(_) => return Ok(()),
                    Ok(false) => {}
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
        loop {
            select! {
                () = schedule.due() => break,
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
