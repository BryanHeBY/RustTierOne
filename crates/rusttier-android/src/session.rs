//! Drive the selected overlay, its installed TUN, and protected socket replacement.

use std::collections::BTreeSet;
use std::error::Error;
use std::io;
use std::path::Path;
use std::time::Duration;

use rusttier::{DirectoryStateStore, ManagedIpPlan, NetworkConfig, NetworkStatus, NodeHandle};
use rusttier::{NodeOptions, NodeRuntime};
use serde_json::{Value, json};
use tokio::sync::watch;
use tun_rs::AsyncDevice;

use super::bridge::Host;
use super::wire::{Binding, Underlay};

#[derive(Clone, Copy)]
pub(super) struct Policy {
    managed: bool,
    global: bool,
    default_route: bool,
    dns: bool,
}

impl Policy {
    pub(super) fn from_flags(flags: i32) -> Self {
        Self {
            managed: flags & 1 != 0,
            global: flags & 2 != 0,
            default_route: flags & 4 != 0,
            dns: flags & 8 != 0,
        }
    }
}

#[derive(PartialEq, Eq)]
struct TunnelPlan {
    ip: ManagedIpPlan,
    dns: Option<rusttier::ManagedDns>,
}

impl TunnelPlan {
    fn select(config: &NetworkConfig, policy: Policy) -> Option<Self> {
        if !policy.managed {
            return None;
        }
        let ip = ManagedIpPlan::from_config_with_default_routes(
            config,
            policy.global,
            policy.default_route,
        )?;
        // VpnService DNS is VPN-wide. Only use controller DNS when the VPN
        // is taking default traffic and all configured servers are on a route.
        let dns = (policy.dns && ip.routes.iter().any(|route| route.target.prefix_len() == 0))
            .then(|| config.dns.normalized_split_dns())
            .flatten()
            .filter(|dns| {
                dns.servers.iter().all(|server| {
                    ip.addresses.iter().any(|address| address.contains(server))
                        || ip.routes.iter().any(|route| route.target.contains(server))
                })
            });
        Some(Self { ip, dns })
    }

    fn remains_authorized_by(&self, next: &Self) -> bool {
        self.dns == next.dns
            && self
                .ip
                .addresses
                .iter()
                .all(|prefix| next.ip.addresses.contains(prefix))
            && self
                .ip
                .routes
                .iter()
                .all(|route| next.ip.routes.contains(route))
    }

    fn json(&self) -> Value {
        let addresses: Vec<_> = self.ip.addresses.iter().map(ToString::to_string).collect();
        let routes: BTreeSet<_> = self
            .ip
            .addresses
            .iter()
            .map(|address| address.trunc())
            .chain(
                self.ip
                    .installation_routes()
                    .into_iter()
                    .map(|route| route.target),
            )
            .map(|route| route.to_string())
            .collect();
        json!({
            "mtu": self.ip.mtu,
            "addresses": addresses,
            "routes": routes,
            "dns": self.dns.as_ref().map(|dns| json!({
                "servers": dns.servers,
                "domain": dns.domain,
            })),
        })
    }
}

pub(super) async fn run(
    host: Host,
    home: &Path,
    network: u64,
    policy: Policy,
    mut active: watch::Receiver<bool>,
    mut network_changes: watch::Receiver<()>,
    peers: watch::Receiver<bool>,
) -> Result<(), Box<dyn Error>> {
    if !*active.borrow() {
        return Ok(());
    }
    let first = Binding::open(1, |fd| host.protect(fd))?;
    let (binding, bindings) = watch::channel(first.clone());
    let store = DirectoryStateStore::open(home)?;
    let runtime = NodeRuntime::start(store, Underlay(bindings), NodeOptions::default()).await?;
    let node = runtime.handle();
    let result = async {
        publish_binding(&node, &first, Vec::new()).await?;
        drop(first);
        let previous = node.memberships().borrow().clone();
        for joined in previous {
            if joined != network {
                node.leave(joined).await?;
            }
        }
        node.join(network).await?;
        let update_binding = async {
            let mut next_id = 2;
            let mut retry = false;
            loop {
                tokio::select! {
                    update = network_changes.changed() => {
                        if update.is_err() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_secs(2)), if retry => {},
                }
                match Binding::open(next_id, |fd| host.protect(fd)) {
                    Ok(next) => {
                        next_id += 1;
                        let retired = binding.send_replace(next.clone()).id();
                        publish_binding(&node, &next, vec![retired]).await?;
                        retry = false;
                    }
                    Err(_) => retry = true,
                }
            }
            Ok::<(), Box<dyn Error>>(())
        };
        tokio::select! {
            _ = active.wait_for(|active| !*active) => Ok(()),
            _ = node.wait_for_stop() => Ok(()),
            result = update_binding => result,
            result = tunnel(&host, &node, network, policy, peers) => result,
        }
    }
    .await;
    let shutdown = runtime.shutdown().await;
    result?;
    Ok(shutdown?)
}

async fn publish_binding(
    node: &NodeHandle,
    binding: &Binding,
    retired: Vec<i64>,
) -> Result<(), Box<dyn Error>> {
    node.update_wire_endpoints(binding.endpoints(), retired)
        .await?;
    Ok(())
}

async fn tunnel(
    host: &Host,
    node: &NodeHandle,
    network: u64,
    policy: Policy,
    mut peers: watch::Receiver<bool>,
) -> Result<(), Box<dyn Error>> {
    let mut port = node
        .ip_port_with_local_addresses(network, Vec::new())
        .await?;
    let sender = port.sender();
    let mut configs = port.configuration();
    let mut device: Option<(AsyncDevice, TunnelPlan)> = None;
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut buffer = vec![0; u16::MAX as usize];
    let mut previous = Value::Null;
    loop {
        let config = configs.borrow_and_update().clone();
        let desired = config
            .as_ref()
            .and_then(|config| TunnelPlan::select(config, policy));
        let mut interface_error = None;
        if device.as_ref().map(|(_, plan)| plan) != desired.as_ref() {
            if let Some((_, installed)) = &device
                && !desired
                    .as_ref()
                    .is_some_and(|next| installed.remains_authorized_by(next))
            {
                sender.set_local_addresses(Some(Vec::new())).await?;
                device = None;
            }
            if let Some(plan) = desired {
                match host.establish(&plan.json().to_string()) {
                    Ok(fd) => {
                        // Android already switched away from the previous TUN.
                        device = None;
                        // SAFETY: VpnService detached and transferred this nonblocking descriptor.
                        let tun = unsafe { AsyncDevice::from_fd(fd) };
                        if configs.has_changed()? {
                            sender.set_local_addresses(Some(Vec::new())).await?;
                            continue;
                        }
                        match tun {
                            Ok(tun) => {
                                sender
                                    .set_local_addresses(Some(plan.ip.neighbor_addresses()))
                                    .await?;
                                device = Some((tun, plan));
                            }
                            Err(error) => {
                                sender.set_local_addresses(Some(Vec::new())).await?;
                                interface_error = Some(error.to_string());
                            }
                        }
                    }
                    Err(error) => interface_error = Some(error.to_string()),
                }
            }
        }
        let include_peers = *peers.borrow_and_update();
        let status = network_view(
            &config,
            node,
            device.as_ref().map(|(_, plan)| plan),
            interface_error,
            include_peers,
        )
        .await?;
        if status != previous {
            host.publish(&status.to_string())?;
            previous = status;
        }
        loop {
            tokio::select! {
                biased;
                changed = configs.changed() => {
                    changed?;
                    break;
                }
                changed = peers.changed() => {
                    if changed.is_err() { return Ok(()); }
                    break;
                }
                _ = tick.tick() => break,
                received = async {
                    match device.as_ref() {
                        Some((tun, _)) => tun.recv(&mut buffer).await,
                        None => std::future::pending().await,
                    }
                } => {
                    let (.., plan) = device.as_ref().expect("read requires an installed TUN");
                    let packet = &buffer[..received?];
                    match sender.enqueue(packet.to_vec(), plan.ip.gateway(packet)) {
                        Ok(()) => {}
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                        Err(error) => return Err(error.into()),
                    }
                }
                packet = port.receive_guarded() => {
                    let Some(packet) = packet else { return Ok(()) };
                    if let Some((tun, _)) = &device
                        && packet.is_deliverable()
                    {
                        match tun.try_send(packet.packet()) {
                            Ok(size) if size == packet.packet().len() => {}
                            Ok(_) => return Err(io::Error::from(io::ErrorKind::WriteZero).into()),
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                            Err(error) => return Err(error.into()),
                        }
                    }
                }
            }
        }
    }
}

async fn network_view(
    config: &Option<NetworkConfig>,
    node: &NodeHandle,
    installed: Option<&TunnelPlan>,
    interface_error: Option<String>,
    include_peers: bool,
) -> Result<Value, Box<dyn Error>> {
    let state = match config.as_ref().map(|config| config.status) {
        None | Some(NetworkStatus::RequestingConfiguration) => "REQUESTING_CONFIGURATION",
        Some(NetworkStatus::Ok) if interface_error.is_some() && installed.is_none() => "PORT_ERROR",
        Some(NetworkStatus::Ok) => "OK",
        Some(NetworkStatus::AccessDenied) => "ACCESS_DENIED",
        Some(NetworkStatus::NotFound) => "NOT_FOUND",
        Some(NetworkStatus::PortError) => "PORT_ERROR",
        Some(NetworkStatus::ClientTooOld) => "CLIENT_TOO_OLD",
        Some(NetworkStatus::AuthenticationRequired) => "AUTHENTICATION_REQUIRED",
        Some(NetworkStatus::Unknown(_)) => "UNKNOWN",
    };
    let peers = if include_peers {
        node.peers().await?
    } else {
        Vec::new()
    };
    let names = if peers.is_empty() {
        Default::default()
    } else {
        node.peer_display_names(peers.iter().map(|peer| peer.id).collect())
            .await?
    };
    let peers: Vec<_> = peers
        .iter()
        .map(|peer| {
            let preferred = peer
                .paths
                .iter()
                .find(|path| path.preferred && !path.expired);
            json!({
                "id": peer.id.to_string(),
                "name": names.get(&peer.id.as_u64()).map(|entry| &entry.name),
                "role": format!("{:?}", peer.role),
                "latency": peer.latency_ms,
                "direct": preferred.is_some(),
            })
        })
        .collect();
    let addresses: Vec<_> = installed
        .into_iter()
        .flat_map(|plan| &plan.ip.addresses)
        .map(ToString::to_string)
        .collect();
    Ok(json!({
        "nodeId": node.id().to_string(),
        "online": node.is_online().await?,
        "state": state,
        "name": config.as_ref().map(|config| &config.name),
        "authenticationUrl": config.as_ref().filter(|_| state == "AUTHENTICATION_REQUIRED")
            .map(|config| &config.authentication_url),
        "hostedOidcRequired": state == "AUTHENTICATION_REQUIRED" && config.as_ref()
            .is_some_and(|config| config.sso.as_ref().is_some_and(|sso| sso.oidc.is_some())),
        "hasInterface": installed.is_some(),
        "addresses": addresses,
        "peersObserved": include_peers,
        "peers": peers,
        "error": interface_error,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retains_old_tun_only_while_its_entire_configuration_remains_authorized() {
        let default = rusttier::ManagedIpRoute {
            target: "0.0.0.0/0".parse().unwrap(),
            gateway: None,
            metric: 0,
        };
        let old = TunnelPlan {
            ip: ManagedIpPlan {
                mtu: 1400,
                addresses: vec!["10.0.0.2/24".parse().unwrap()],
                routes: vec![default],
            },
            dns: None,
        };
        let mut next = TunnelPlan {
            ip: old.ip.clone(),
            dns: None,
        };
        next.ip.mtu = 1280;
        assert!(old.remains_authorized_by(&next));
        next.ip.routes.clear();
        assert!(!old.remains_authorized_by(&next));
        next.ip.routes.push(default);
        next.ip.addresses = vec!["10.0.0.3/24".parse().unwrap()];
        assert!(!old.remains_authorized_by(&next));
    }
}
