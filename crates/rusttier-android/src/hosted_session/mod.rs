//! Official hosted single-TUN session controller, route proposal engine, and management loop.

mod management;
mod moon_diagnostics;
mod route_plan;
mod state;
mod tunnel;

use std::error::Error;
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use rusttier::{DirectoryStateStore, NodeOptions, NodeRuntime, OwnedIpInbox};
use tokio::sync::{mpsc, watch};

use crate::moon_paths::{self, ActiveStreams};
use crate::wire::Underlay;

const MAX_JSON_BYTES: usize = 65_536;
const MAX_RX_QUEUE: usize = 64;
const MAX_MANAGEMENT_REQUESTS: usize = 64;
const QUALIFICATION_TTL: Duration = Duration::from_secs(120);

#[cfg(feature = "hosted-service-ports")]
pub(super) use state::HostedOwnedIpGate;
pub(super) use state::{HostedSessionHandle, ManagementRefusal};

pub(super) async fn run(
    handle: Arc<HostedSessionHandle>,
    home: &Path,
) -> Result<(), Box<dyn Error>> {
    let mut active_rx = handle.active_watch.subscribe();
    let mut refresh_rx = handle.refresh_watch.subscribe();
    let mut profiles_rx = handle.profiles_watch.subscribe();
    if !*active_rx.borrow() {
        return Ok(());
    }
    let first = handle.host.open_binding(1)?;
    let (binding_tx, binding_rx) = watch::channel(first.clone());
    let store = DirectoryStateStore::open(home)?;
    let (transport, moon_streams) = rusttier::MoonTcpTransport::new(Underlay(binding_rx.clone()));
    let active_streams = Rc::new(ActiveStreams::default());
    let inbox = Arc::new(OwnedIpInbox::default());
    let runtime = NodeRuntime::start_with_owned_ip_ingress(
        store,
        transport,
        NodeOptions {
            peer_speed_test_responder: handle.responder,
            ..NodeOptions::default()
        },
        inbox.clone(),
    )
    .await?;
    let node = runtime.handle();
    let (mgmt_tx, mgmt_rx) = mpsc::channel(MAX_MANAGEMENT_REQUESTS);
    let stopped_during_start = {
        let mut state = handle.state.lock().unwrap();
        if state.stopped || !*active_rx.borrow() {
            true
        } else {
            state.worker_thread = Some(std::thread::current().id());
            state.inbox = Some(inbox.clone());
            state.node = Some(node.clone());
            false
        }
    };
    if stopped_during_start {
        let _ = runtime.shutdown().await;
        return Ok(());
    }
    {
        let mut tx = handle.mgmt_tx.lock().unwrap();
        if handle.is_stopped() {
            drop(tx);
            let _ = runtime.shutdown().await;
            return Ok(());
        }
        *tx = Some(mgmt_tx);
    }

    let result = async {
        node.update_wire_endpoints(first.endpoints(), Vec::new())
            .await?;
        drop(first);

        let update_binding = async {
            let mut next_id = 2i64;
            let mut retry = false;
            loop {
                tokio::select! {
                    update = refresh_rx.changed() => {
                        if update.is_err() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_secs(2)), if retry => {},
                }
                match handle.host.open_binding(next_id) {
                    Ok(next) => {
                        next_id += 1;
                        let retired_streams = active_streams.retire(&moon_streams);
                        let retired = binding_tx.send_replace(next.clone()).id();
                        let retired_mgmt = {
                            let mut state = handle.state.lock().unwrap();
                            state.retire_active();
                            state.bump_management_epoch()
                        };
                        handle.ack_watch.send_modify(|n| *n = n.wrapping_add(1));
                        handle.publish_retired(retired_mgmt);
                        node.update_wire_endpoints(next.endpoints(), vec![retired])
                            .await?;
                        if !retired_streams.is_empty() {
                            node.retire_moon_streams(retired_streams).await?;
                        }
                        let _ = handle.host.hosted_changed();
                        retry = false;
                    }
                    Err(_) => retry = true,
                }
            }
            Ok::<(), Box<dyn Error>>(())
        };

        let wake_inbox = {
            let host = handle.host.clone();
            let inbox = inbox.clone();
            async move {
                loop {
                    inbox.ready().await;
                    let _ = host.hosted_changed();
                }
            }
        };

        let (_choices_tx, choices_rx) = watch::channel("[]".to_owned());
        let drive_tunnel = tunnel::run(&handle, &node, &mut profiles_rx, &binding_rx);
        let drive_mgmt = management::manage_requests(
            handle.clone(),
            node.clone(),
            moon_streams.clone(),
            binding_rx.clone(),
            mgmt_rx,
        );

        tokio::select! {
            _ = active_rx.wait_for(|active| !*active) => Ok(()),
            _ = node.wait_for_stop() => Ok(()),
            result = update_binding => result,
            () = wake_inbox => Ok(()),
            () = drive_mgmt => Ok(()),
            result = moon_paths::run(handle.host.clone(), &node, &moon_streams, binding_rx.clone(), choices_rx, active_streams.clone()) =>
                result.map_err(Into::into),
            result = drive_tunnel => result,
        }
    }
    .await;

    let shutdown = runtime.shutdown().await;
    result?;
    Ok(shutdown?)
}
