//! Attach an authorized RustTier network to a macOS utun interface.

#![cfg(target_os = "macos")]
#![warn(missing_docs)]

mod device;

use std::io;

use rusttier::{IpPort, ManagedIpPlan};
use tokio::select;

use device::Adapter;

/// Forward IP packets through utun while the network is authorized.
///
/// The caller needs permission to configure utun and routes. The adapter
/// and associated routes are retired on authorization loss, leave or shutdown.
/// Controller default routes are excluded to preserve the underlay.
pub async fn serve_tun(mut port: IpPort, allow_global: bool) -> io::Result<()> {
    let mut config = port.configuration();
    let sender = port.sender();
    let mut active = None;
    let mut buffer = vec![0; u16::MAX as usize];
    loop {
        let plan = config
            .borrow_and_update()
            .as_ref()
            .and_then(|config| ManagedIpPlan::from_config(config, allow_global));
        if plan.as_ref() != active.as_ref().map(|(plan, _)| plan) {
            drop(active.take());
            if let Some(plan) = plan {
                let adapter = Adapter::open(&plan)?;
                active = Some((plan, adapter));
            }
        }
        if let Some((plan, adapter)) = &active {
            loop {
                select! {
                    changed = config.changed() => {
                        if changed.is_err() {
                            return Ok(());
                        }
                        break;
                    }
                    received = adapter.device.recv(&mut buffer) => {
                        let packet = &buffer[..received?];
                        match sender.enqueue(packet.to_vec(), plan.gateway(packet)) {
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
        } else if config.changed().await.is_err() {
            return Ok(());
        }
    }
}
