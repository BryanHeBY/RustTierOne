//! Overlay membership sync, route proposal publication, and status reporting loop.

use std::collections::BTreeMap;
use std::error::Error;
use std::sync::Arc;
use std::time::Duration;

use rusttier::{IpSender, NetworkConfig, NetworkStatus, NodeHandle};
use serde_json::{Value, json};
use tokio::sync::{mpsc, watch};

use super::MAX_RX_QUEUE;
use super::route_plan::{HostedRoutePlan, NetworkPolicy};
use super::state::HostedSessionHandle;
use crate::wire::Binding;

struct Overlay {
    sender: IpSender,
    config: watch::Receiver<Option<NetworkConfig>>,
    reader: tokio::task::JoinHandle<()>,
}

impl Drop for Overlay {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

pub(super) async fn run(
    handle: &Arc<HostedSessionHandle>,
    node: &NodeHandle,
    profiles: &mut watch::Receiver<(i64, BTreeMap<u64, NetworkPolicy>)>,
    bindings: &watch::Receiver<Arc<Binding>>,
) -> Result<(), Box<dyn Error>> {
    let mut overlays = BTreeMap::<u64, Overlay>::new();
    let mut applied_addresses = BTreeMap::<u64, Vec<rusttier::AddressPrefix>>::new();
    // The node may have restored enabled memberships even when the first selection is empty.
    let mut current_policies = None;
    let (change_tx, mut changes) = mpsc::channel::<()>(1);
    let mut status_tick = tokio::time::interval(Duration::from_secs(2));
    status_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_status = Value::Null;
    let mut binding_watch = bindings.clone();
    let mut ack_rx = handle.ack_watch.subscribe();

    loop {
        let (selection_id, desired) = profiles.borrow_and_update().clone();
        if current_policies.as_ref() != Some(&desired) {
            for membership in node.network_memberships().await? {
                if membership.enabled && !desired.contains_key(&membership.id) {
                    node.set_network_enabled(membership.id, false).await?;
                    overlays.remove(&membership.id);
                    applied_addresses.remove(&membership.id);
                    handle.state.lock().unwrap().senders.remove(&membership.id);
                }
            }
            for &id in desired.keys() {
                if overlays.contains_key(&id) {
                    continue;
                }
                node.join(id).await?;
                let mut port = node.ip_port_with_local_addresses(id, Vec::new()).await?;
                let config = port.configuration();
                let sender = port.sender();
                let mut updates = config.clone();
                let change_tx = change_tx.clone();
                let reader_handle = handle.clone();
                let mut installation = handle.ack_watch.subscribe();
                let reader = tokio::spawn(async move {
                    let handle = reader_handle;
                    loop {
                        installation.borrow_and_update();
                        let gate = handle
                            .state
                            .lock()
                            .unwrap()
                            .active
                            .as_ref()
                            .filter(|active| active.acknowledged)
                            .map(|active| active.gate.clone());
                        tokio::select! {
                            biased;
                            _ = installation.changed() => continue,
                            update = updates.changed() => {
                                if update.is_err() {
                                    break;
                                }
                                let _ = change_tx.try_send(());
                            }
                            packet = port.receive_guarded() => {
                                let Some(packet) = packet else {
                                    break;
                                };
                                // Do not let a packet sit in an unversioned queue between
                                // the IP port and a replacement TUN (even with the same IP).
                                let Some(gate) = gate else { continue };
                                {
                                    let mut state = handle.state.lock().unwrap();
                                    if !gate.is_active() || state.rx_queue.len() >= MAX_RX_QUEUE {
                                        continue;
                                    }
                                    state.rx_queue.push_back((id, packet));
                                }
                                let _ = handle.host.hosted_changed();
                            }
                        }
                    }
                });
                handle
                    .state
                    .lock()
                    .unwrap()
                    .senders
                    .insert(id, sender.clone());
                overlays.insert(
                    id,
                    Overlay {
                        sender,
                        config,
                        reader,
                    },
                );
            }
            current_policies = Some(desired);
        }

        let configs: BTreeMap<u64, Option<NetworkConfig>> = overlays
            .iter_mut()
            .map(|(&id, overlay)| (id, overlay.config.borrow_and_update().clone()))
            .collect();
        ack_rx.borrow_and_update();
        let binding_id = binding_watch.borrow_and_update().id();
        let plan = HostedRoutePlan::build(&configs, current_policies.as_ref().unwrap());
        handle.install_proposal(selection_id, plan, binding_id);
        let ack_plan = {
            let state = handle.state.lock().unwrap();
            state
                .active
                .as_ref()
                .filter(|a| a.acknowledged)
                .map(|a| a.plan.clone())
        };
        for (&id, overlay) in &overlays {
            let desired_addrs = ack_plan
                .as_ref()
                .map(|plan| plan.local_addresses(id))
                .unwrap_or_default();
            if applied_addresses.get(&id) != Some(&desired_addrs) {
                overlay
                    .sender
                    .set_local_addresses(Some(desired_addrs.clone()))
                    .await?;
                applied_addresses.insert(id, desired_addrs);
            }
        }

        if let Some(status) = build_status(node, handle, selection_id, &configs).await?
            && status != last_status
        {
            let encoded = status.to_string();
            let host = handle.host.clone();
            if matches!(
                tokio::task::spawn_blocking(move || host.publish_status(&encoded)).await,
                Ok(Ok(_))
            ) {
                last_status = status;
            }
        }

        loop {
            tokio::select! {
                changed = profiles.changed() => { changed?; break; }
                changed = ack_rx.changed() => {
                    if changed.is_err() { return Ok(()); }
                    break;
                }
                changed = binding_watch.changed() => {
                    if changed.is_err() { return Ok(()); }
                    break;
                }
                _ = changes.recv() => break,
                _ = status_tick.tick() => {
                    if let Some(status) = build_status(node, handle, selection_id, &configs).await?
                        && status != last_status
                    {
                        let encoded = status.to_string();
                        let host = handle.host.clone();
                        if matches!(tokio::task::spawn_blocking(move || host.publish_status(&encoded)).await, Ok(Ok(_))) { last_status = status; }
                    }
                }
            }
        }
    }
}

async fn build_status(
    node: &NodeHandle,
    handle: &HostedSessionHandle,
    selection_id: i64,
    configs: &BTreeMap<u64, Option<NetworkConfig>>,
) -> Result<Option<Value>, Box<dyn Error>> {
    let (selection_generation, active_route) = {
        let state = handle.state.lock().unwrap();
        if state.selection_id != selection_id {
            return Ok(None);
        }
        let installed = state
            .active
            .as_ref()
            .filter(|a| a.acknowledged)
            .map(|a| a.plan.clone());
        (state.selection_id, installed)
    };
    let profiles: Vec<Value> = configs
        .iter()
        .map(|(&id, config)| {
            let state_name = match config.as_ref().map(|c| c.status) {
                None | Some(NetworkStatus::RequestingConfiguration) => "REQUESTING_CONFIGURATION",
                Some(NetworkStatus::Ok) => "OK",
                Some(NetworkStatus::AccessDenied) => "ACCESS_DENIED",
                Some(NetworkStatus::NotFound) => "NOT_FOUND",
                Some(NetworkStatus::PortError) => "PORT_ERROR",
                Some(NetworkStatus::ClientTooOld) => "CLIENT_TOO_OLD",
                Some(NetworkStatus::AuthenticationRequired) => "AUTHENTICATION_REQUIRED",
                Some(NetworkStatus::Unknown(_)) => "UNKNOWN",
            };
            let addresses: Vec<String> = active_route
                .as_ref()
                .and_then(|plan| plan.networks.get(&id))
                .map(|plan| {
                    plan.addresses
                        .iter()
                        .map(|(a, len)| format!("{a}/{len}"))
                        .collect()
                })
                .unwrap_or_default();
            json!({
                "id": format!("{id:016x}"),
                "state": state_name,
                "name": config.as_ref().map(|c| &c.name),
                "authenticationUrl": config
                    .as_ref()
                    .filter(|_| state_name == "AUTHENTICATION_REQUIRED")
                    .map(|c| &c.authentication_url),
                "hostedOidcRequired": state_name == "AUTHENTICATION_REQUIRED"
                    && config
                        .as_ref()
                        .is_some_and(|c| c.sso.as_ref().is_some_and(|sso| sso.oidc.is_some())),
                "hasInterface": !addresses.is_empty(),
                "addresses": addresses,
                "error": Value::Null,
            })
        })
        .collect();
    Ok(Some(json!({
        "nodeId": node.id().to_string(),
        "online": node.is_online().await?,
        "hasInterface": active_route.is_some(),
        "selectionGeneration": selection_generation,
        "profiles": profiles,
        "peersObserved": false,
        "peers": [],
    })))
}
