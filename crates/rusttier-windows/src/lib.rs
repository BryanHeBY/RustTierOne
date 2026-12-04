//! Attach an authorized RustTier network to a Windows Wintun interface.

#![cfg(windows)]
#![warn(missing_docs)]

mod device;
mod policy;

use std::io;
use std::path::Path;

use rusttier::IpPort;
use tokio::select;

use device::Adapter;
use policy::TunPlan;

/// Forward packets through a Wintun adapter while the network is authorized.
///
/// Pass the path to the official Wintun DLL for this executable's architecture.
/// The adapter and its routes are retired on authorization loss, leave,
/// shutdown, or cancellation. The controller's default routes are excluded
/// so the node's underlay can continue to use the physical network.
pub async fn serve_tun(mut port: IpPort, wintun_dll: &Path, allow_global: bool) -> io::Result<()> {
    let mut config = port.configuration();
    let sender = port.sender();
    let mut adapter = None;
    let mut active_plan = None;
    let mut buffer = vec![0; u16::MAX as usize];
    loop {
        let plan = config
            .borrow_and_update()
            .as_ref()
            .and_then(|config| TunPlan::from_config(config, allow_global));
        if plan != active_plan {
            // Release old routes and the old device before applying the new plan.
            drop(adapter.take());
            adapter = plan
                .as_ref()
                .map(|plan| Adapter::open(wintun_dll, plan))
                .transpose()?;
            active_plan = plan;
        }
        let Some(adapter) = &adapter else {
            if config.changed().await.is_err() {
                return Ok(());
            }
            continue;
        };
        let plan = active_plan.as_ref().expect("an adapter has a plan");
        select! {
            changed = config.changed() => {
                if changed.is_err() {
                    return Ok(());
                }
            }
            received = adapter.device().recv(&mut buffer) => {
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
                    match adapter.device().try_send(packet.packet()) {
                        Ok(size) if size == packet.packet().len() => {}
                        Ok(_) => return Err(io::ErrorKind::WriteZero.into()),
                        // Avoid a blocking ring write that could outlive authorization.
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                        Err(error) => return Err(error),
                    }
                }
            }
        }
    }
}
