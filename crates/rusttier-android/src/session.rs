//! Drive the selected overlays, a shared TUN, and protected socket replacement.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::error::Error;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::Poll;
use std::time::Duration;

use rusttier::{DirectoryStateStore, ManagedIpPlan, NetworkConfig, NetworkStatus, NodeHandle};
use rusttier::{IpSender, NodeOptions, NodeRuntime, ReceivedIpPacket};
use serde_json::{Value, json};
use tokio::sync::{mpsc, watch};
use tun_rs::AsyncDevice;

use super::bridge::Host;
use super::wire::{Binding, Underlay};

#[derive(Clone, Copy, Eq, PartialEq)]
struct Policy {
    managed: bool,
    global: bool,
    default_route: bool,
    dns: bool,
}

impl Policy {
    fn from_flags(flags: i32) -> Self {
        Self {
            managed: flags & 1 != 0,
            global: flags & 2 != 0,
            default_route: flags & 4 != 0,
            dns: flags & 8 != 0,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
struct TunnelPlan {
    ip: ManagedIpPlan,
    dns: Option<rusttier::ManagedDns>,
}

impl TunnelPlan {
    fn select(config: &NetworkConfig, policy: Policy) -> Option<Self> {
        if !policy.managed {
            return None;
        }
        let mut ip = ManagedIpPlan::from_config_with_default_routes(
            config,
            policy.global,
            policy.default_route,
        )?;
        // A local subnet may not install an implicit default route.
        ip.addresses.retain(|address| address.prefix_len() != 0);
        if ip.addresses.is_empty() {
            return None;
        }
        ip.routes = ip.installation_routes();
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
}

#[derive(Clone, PartialEq, Eq)]
struct SharedTunnel(BTreeMap<u64, TunnelPlan>);

impl SharedTunnel {
    /// Give equal non-default prefixes a single owner. A competing profile
    /// remains joined, with a port error, until its local routes can be installed.
    fn select<'a>(
        candidates: impl Iterator<Item = (u64, &'a NetworkConfig, Policy)>,
    ) -> (Self, BTreeSet<u64>) {
        let mut plans = BTreeMap::new();
        let mut seen_addresses = BTreeSet::new();
        let mut seen_prefixes = BTreeSet::new();
        let mut conflicts = BTreeSet::new();
        let mut default_owner = None;
        for (id, config, policy) in candidates {
            let Some(mut plan) = TunnelPlan::select(config, policy) else {
                continue;
            };
            let prefixes = plan
                .ip
                .addresses
                .iter()
                .map(|address| address.trunc())
                .chain(plan.ip.routes.iter().map(|route| route.target))
                .filter(|prefix| prefix.prefix_len() > 0)
                .collect::<BTreeSet<_>>();
            if !prefixes.is_disjoint(&seen_prefixes)
                || plan
                    .ip
                    .addresses
                    .iter()
                    .any(|address| seen_addresses.contains(&address.addr()))
            {
                conflicts.insert(id);
                continue;
            }
            seen_addresses.extend(plan.ip.addresses.iter().map(|address| address.addr()));
            seen_prefixes.extend(prefixes);
            // Android's resolver is global to the VPN. Keep both defaults
            // and controller DNS on the same overlay.
            if default_owner.is_some() {
                plan.ip
                    .routes
                    .retain(|route| route.target.prefix_len() != 0);
                plan.dns = None;
            } else if plan
                .ip
                .routes
                .iter()
                .any(|route| route.target.prefix_len() == 0)
            {
                default_owner = Some(id);
            }
            plans.insert(id, plan);
        }
        (Self(plans), conflicts)
    }

    fn remains_authorized_by(&self, next: &Self) -> bool {
        self.0.iter().all(|(id, current)| {
            next.0
                .get(id)
                .is_some_and(|next| current.remains_authorized_by(next))
        })
    }

    fn json(&self) -> Value {
        let addresses: BTreeSet<_> = self
            .0
            .values()
            .flat_map(|plan| &plan.ip.addresses)
            .map(ToString::to_string)
            .collect();
        let routes: BTreeSet<_> = self
            .0
            .values()
            .flat_map(|plan| {
                plan.ip
                    .addresses
                    .iter()
                    .map(|address| address.trunc())
                    .chain(plan.ip.routes.iter().map(|route| route.target))
            })
            .map(|route| route.to_string())
            .collect();
        let mtu = self
            .0
            .values()
            .map(|plan| plan.ip.mtu)
            .min()
            .expect("nonempty tunnel");
        let dns = self.0.values().find_map(|plan| plan.dns.as_ref());
        json!({
            "mtu": mtu,
            "addresses": addresses,
            "routes": routes,
            "dns": dns.map(|dns| json!({ "servers": dns.servers, "domain": dns.domain })),
        })
    }

    fn route(&self, packet: &[u8]) -> Option<(u64, Option<IpAddr>)> {
        let (source, destination) = packet_endpoints(packet)?;
        let (id, _, gateway) = self
            .0
            .iter()
            .flat_map(|(&id, plan)| {
                plan.ip
                    .addresses
                    .iter()
                    .map(move |address| (id, address.trunc(), None))
                    .chain(
                        plan.ip
                            .routes
                            .iter()
                            .map(move |route| (id, route.target, route.gateway)),
                    )
            })
            .filter(|(_, prefix, _)| prefix.contains(&destination))
            .max_by_key(|(_, prefix, _)| prefix.prefix_len())?;
        self.accepts_local_address(id, source)
            .then_some((id, gateway))
    }

    /// Preserve address ownership in both directions when overlays share a TUN.
    fn accepts_local_address(&self, id: u64, local: IpAddr) -> bool {
        self.0.contains_key(&id)
            && !self.0.iter().any(|(&owner, plan)| {
                owner != id
                    && plan
                        .ip
                        .addresses
                        .iter()
                        .any(|address| address.addr() == local)
            })
    }
}

fn packet_endpoints(packet: &[u8]) -> Option<(IpAddr, IpAddr)> {
    match packet.first()? >> 4 {
        4 => {
            let address = |start| {
                <[u8; 4]>::try_from(packet.get(start..start + 4)?)
                    .ok()
                    .map(|bytes| IpAddr::from(Ipv4Addr::from(bytes)))
            };
            Some((address(12)?, address(16)?))
        }
        6 => {
            let address = |start| {
                <[u8; 16]>::try_from(packet.get(start..start + 16)?)
                    .ok()
                    .map(|bytes| IpAddr::from(Ipv6Addr::from(bytes)))
            };
            Some((address(8)?, address(24)?))
        }
        _ => None,
    }
}

#[derive(serde::Deserialize)]
struct Selection {
    id: String,
    flags: i32,
}

#[derive(serde::Deserialize)]
struct SelectionRequest {
    generation: i64,
    profiles: Vec<Selection>,
}

fn selections(encoded: &str) -> Result<(i64, BTreeMap<u64, Policy>), Box<dyn Error>> {
    let request: SelectionRequest = serde_json::from_str(encoded)?;
    let policies = request
        .profiles
        .into_iter()
        .map(|profile| {
            let id = u64::from_str_radix(&profile.id, 16)?;
            if id == 0 || profile.id.len() != 16 {
                return Err("invalid network ID".into());
            }
            Ok((id, Policy::from_flags(profile.flags)))
        })
        .collect::<Result<_, Box<dyn Error>>>()?;
    Ok((request.generation, policies))
}

pub(super) struct Signals {
    pub(super) active: watch::Receiver<bool>,
    pub(super) network_changes: watch::Receiver<()>,
    pub(super) peers: watch::Receiver<bool>,
    pub(super) moon_edits: watch::Receiver<String>,
    pub(super) moon_preferences: watch::Receiver<String>,
    pub(super) moon_probe: watch::Receiver<String>,
    pub(super) peer_speed: watch::Receiver<String>,
    pub(super) peer_speed_support: watch::Receiver<String>,
    pub(super) peer_speed_responder: watch::Receiver<bool>,
    pub(super) peer_ip_request: mpsc::Receiver<(u64, u64)>,
    pub(super) names: watch::Receiver<String>,
    pub(super) profiles: watch::Receiver<String>,
}

pub(super) async fn run(host: Host, home: &Path, signals: Signals) -> Result<(), Box<dyn Error>> {
    let Signals {
        mut active,
        mut network_changes,
        peers,
        moon_edits,
        moon_preferences,
        moon_probe,
        peer_speed,
        peer_speed_support,
        mut peer_speed_responder,
        mut peer_ip_request,
        names,
        profiles,
    } = signals;
    if !*active.borrow() {
        return Ok(());
    }
    let host = Arc::new(host);
    let first = host.open_binding(1)?;
    let (binding, bindings) = watch::channel(first.clone());
    let store = DirectoryStateStore::open(home)?;
    let (transport, moon_streams) = rusttier::MoonTcpTransport::new(Underlay(bindings.clone()));
    let active_streams = Rc::new(super::moon_paths::ActiveStreams::default());
    let initial_responder = *peer_speed_responder.borrow_and_update();
    let runtime = NodeRuntime::start(
        store,
        transport,
        NodeOptions {
            peer_speed_test_responder: initial_responder,
            ..NodeOptions::default()
        },
    )
    .await?;
    let node = runtime.handle();
    let result = async {
        publish_binding(&node, &first, Vec::new()).await?;
        drop(first);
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
                match host.open_binding(next_id) {
                    Ok(next) => {
                        next_id += 1;
                        let retired_streams = active_streams.retire(&moon_streams);
                        let retired = binding.send_replace(next.clone()).id();
                        publish_binding(&node, &next, vec![retired]).await?;
                        if !retired_streams.is_empty() {
                            node.retire_moon_streams(retired_streams).await?;
                        }
                        retry = false;
                    }
                    Err(_) => retry = true,
                }
            }
            Ok::<(), Box<dyn Error>>(())
        };
        let moon_observation = peers.clone();
        let request_peer_ips = async {
            while let Some((peer, network)) = peer_ip_request.recv().await {
                let _ = node.request_peer_network_credentials(peer, network).await;
            }
        };
        let update_responder = async {
            while peer_speed_responder.changed().await.is_ok() {
                let enabled = *peer_speed_responder.borrow_and_update();
                node.set_peer_speed_test_responder(enabled).await?;
            }
            Ok::<(), rusttier::RuntimeError>(())
        };
        tokio::select! {
            _ = active.wait_for(|active| !*active) => Ok(()),
            _ = node.wait_for_stop() => Ok(()),
            result = update_binding => result,
            result = update_responder => result.map_err(Into::into),
            () = super::moons::manage(&host, &node, moon_edits, moon_observation) => Ok(()),
            () = super::moons::probe_requests(&host, &node, &moon_streams, bindings.clone(), moon_probe) => Ok(()),
            () = super::peer_speed::run(&host, &node, &moon_streams, bindings.clone(), peer_speed) => Ok(()),
            () = super::peer_speed::check_support(&host, &node, peer_speed_support) => Ok(()),
            () = request_peer_ips => Ok(()),
            result = super::moon_paths::run(host.clone(), &node, &moon_streams, bindings, moon_preferences, active_streams.clone()) =>
                result.map_err(Into::into),
            result = super::names::apply_updates(&node, names) => result,
            result = tunnel(&host, &node, profiles, peers) => result,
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

async fn reconcile(
    node: &NodeHandle,
    overlays: &mut BTreeMap<u64, Overlay>,
    desired: &BTreeMap<u64, Policy>,
    packets: &mpsc::Sender<(u64, ReceivedIpPacket)>,
    changes: &mpsc::Sender<()>,
) -> Result<(), Box<dyn Error>> {
    for membership in node.network_memberships().await? {
        if membership.enabled && !desired.contains_key(&membership.id) {
            node.set_network_enabled(membership.id, false).await?;
            overlays.remove(&membership.id);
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
        let packets = packets.clone();
        let changes = changes.clone();
        let reader = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    update = updates.changed() => {
                        if update.is_err() { break; }
                        let _ = changes.try_send(());
                    }
                    packet = port.receive_guarded() => {
                        let Some(packet) = packet else { break; };
                        let _ = packets.try_send((id, packet));
                    }
                }
            }
        });
        overlays.insert(
            id,
            Overlay {
                config,
                sender,
                reader,
            },
        );
    }
    Ok(())
}

async fn apply_addresses(
    overlays: &BTreeMap<u64, Overlay>,
    plan: Option<&SharedTunnel>,
) -> io::Result<()> {
    for (&id, overlay) in overlays {
        let addresses = plan
            .and_then(|plan| plan.0.get(&id))
            .map(|plan| plan.ip.neighbor_addresses())
            .unwrap_or_default();
        overlay.sender.set_local_addresses(Some(addresses)).await?;
    }
    Ok(())
}

// Only congested networks use this extra queue. Bound both per-network and
// total staging, independent of each SDK port's own queue. At the maximum TUN
// read size these 64 slots hold less than 4 MiB of packet payload.
const TX_PER_NETWORK: usize = 16;
const TX_TOTAL: usize = 64;

struct NetworkBacklog {
    id: u64,
    packets: VecDeque<(Vec<u8>, Option<IpAddr>)>,
}

#[derive(Default)]
struct PendingTx {
    queues: VecDeque<NetworkBacklog>,
    total: usize,
    dropped: Arc<AtomicU64>,
}

impl PendingTx {
    fn clear(&mut self) {
        self.queues.clear();
        self.total = 0;
    }

    fn push(&mut self, id: u64, packet: &[u8], gateway: Option<IpAddr>) {
        let queue = self.queues.iter_mut().find(|queue| queue.id == id);
        if self.total == TX_TOTAL
            || queue
                .as_ref()
                .is_some_and(|q| q.packets.len() == TX_PER_NETWORK)
        {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let entry = match queue {
            Some(entry) => entry,
            None => {
                self.queues.push_back(NetworkBacklog {
                    id,
                    packets: VecDeque::new(),
                });
                self.queues.back_mut().unwrap()
            }
        };
        entry.packets.push_back((packet.to_vec(), gateway));
        self.total += 1;
    }

    fn submit(
        &mut self,
        id: u64,
        sender: &IpSender,
        packet: &[u8],
        gateway: Option<IpAddr>,
    ) -> io::Result<()> {
        // Never bypass older packets queued for the same overlay.
        if !self.queues.iter().any(|queue| queue.id == id) {
            match sender.try_reserve_enqueue() {
                Ok(permit) => {
                    permit.send(packet.to_vec(), gateway);
                    return Ok(());
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error),
            }
        }
        self.push(id, packet, gateway);
        Ok(())
    }

    fn poll_ready<T>(&self, mut poll: impl FnMut(u64) -> Poll<T>) -> Poll<(usize, T)> {
        for (index, queue) in self.queues.iter().enumerate() {
            if let Poll::Ready(slot) = poll(queue.id) {
                return Poll::Ready((index, slot));
            }
        }
        Poll::Pending
    }

    // One packet per turn. A blocked queue has no effect on another queue's turn.
    fn pop(&mut self, index: usize) -> (u64, Vec<u8>, Option<IpAddr>) {
        let mut queue = self.queues.remove(index).unwrap();
        let id = queue.id;
        let (packet, gateway) = queue.packets.pop_front().unwrap();
        self.total -= 1;
        if !queue.packets.is_empty() {
            self.queues.push_back(queue);
        }
        (id, packet, gateway)
    }
}

#[derive(Clone)]
struct StatusContext {
    selection_generation: i64,
    tx_dropped: Arc<AtomicU64>,
    configs: BTreeMap<u64, Option<NetworkConfig>>,
    installed: Option<SharedTunnel>,
    conflicts: BTreeSet<u64>,
    interface_error: Option<String>,
    include_peers: bool,
    refresh_generation: u64,
}

/// Advance the published revision only after both the SDK snapshot and the
/// host callback succeed. Coalesce changes during backoff into the newest view.
async fn maintain_status<Read, Publish>(
    mut rx: watch::Receiver<StatusContext>,
    mut read: impl FnMut(StatusContext, bool) -> Read,
    mut publish: impl FnMut(String) -> Publish,
) where
    Read: Future<Output = io::Result<Value>>,
    Publish: Future<Output = io::Result<()>>,
{
    const MIN_RETRY: Duration = Duration::from_millis(250);
    const PERIOD: Duration = Duration::from_secs(2);
    let mut retry = MIN_RETRY;
    let mut previous = Value::Null;
    let mut last_refresh = None;
    loop {
        let ctx = rx.borrow_and_update().clone();
        let refresh = ctx.include_peers && Some(ctx.refresh_generation) != last_refresh;
        let generation = ctx.selection_generation;
        let tx_dropped = ctx.tx_dropped.load(Ordering::Relaxed);
        let refresh_generation = ctx.refresh_generation;
        let attempt: io::Result<()> = async {
            let mut status = read(ctx, refresh).await?;
            status["selectionGeneration"] = json!(generation);
            status["tunTxQueueDrops"] = json!(tx_dropped);
            // A successful unchanged sample is still a heartbeat. The Android
            // UI ages it out if observation or its publisher subsequently stops.
            if status != previous || status["peersObserved"] == true {
                publish(status.to_string()).await?;
                previous = status;
            }
            if refresh {
                last_refresh = Some(refresh_generation);
            }
            Ok(())
        }
        .await;
        if let Err(error) = attempt {
            if retry == MIN_RETRY {
                eprintln!("rusttier-android could not publish status, retrying: {error}");
            }
            if rx.has_changed().is_err() {
                return;
            }
            tokio::time::sleep(retry).await;
            retry = (retry * 2).min(PERIOD);
            continue;
        }
        retry = MIN_RETRY;
        tokio::select! {
            changed = rx.changed() => {
                if changed.is_err() { return; }
            }
            _ = tokio::time::sleep(PERIOD) => {}
        }
    }
}

async fn tunnel(
    host: &Arc<Host>,
    node: &NodeHandle,
    mut profiles: watch::Receiver<String>,
    mut peers: watch::Receiver<bool>,
) -> Result<(), Box<dyn Error>> {
    struct StatusTask(tokio::task::JoinHandle<()>);
    impl Drop for StatusTask {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    let mut overlays = BTreeMap::<u64, Overlay>::new();
    let mut policies = BTreeMap::new();
    let (packet_tx, mut packets) = mpsc::channel(64);
    let (change_tx, mut changes) = mpsc::channel(1);
    let mut device: Option<(AsyncDevice, SharedTunnel)> = None;
    let mut pending_rx: Option<(u64, rusttier::ReceivedIpPacket)> = None;
    let mut pending_tx = PendingTx::default();
    let mut buffer = vec![0; u16::MAX as usize];
    let mut refresh_generation = 1u64;
    let mut status_tx: Option<watch::Sender<StatusContext>> = None;
    let mut status_task: Option<StatusTask> = None;
    let result = async {
        loop {
            let (selection_generation, desired) = selections(&profiles.borrow_and_update())?;
            if policies != desired {
                pending_tx.clear();
                reconcile(node, &mut overlays, &desired, &packet_tx, &change_tx).await?;
                policies = desired;
            }
            if configs_changed(&overlays) {
                // Never carry staged packets across an authorization or MTU change.
                pending_tx.clear();
            }
            let configs: BTreeMap<_, _> = overlays
                .iter_mut()
                .map(|(&id, overlay)| (id, overlay.config.borrow_and_update().clone()))
                .collect();
            let (plan, conflicts) = SharedTunnel::select(
                configs
                    .iter()
                    .filter_map(|(&id, config)| Some((id, config.as_ref()?, policies[&id]))),
            );
            let desired = (!plan.0.is_empty()).then_some(plan);
            let mut interface_error = None;
            if device.as_ref().map(|(_, plan)| plan) != desired.as_ref() {
                if let Some((_, installed)) = &device
                    && !desired
                        .as_ref()
                        .is_some_and(|next| installed.remains_authorized_by(next))
                {
                    device = None;
                    pending_rx = None;
                    pending_tx.clear();
                    apply_addresses(&overlays, None).await?;
                }
                if let Some(plan) = desired {
                    match host.establish(&plan.json().to_string()) {
                        Ok(fd) => {
                            // Android already switched away from the previous TUN.
                            device = None;
                            pending_rx = None;
                            pending_tx.clear();
                            // SAFETY: VpnService detached and transferred this nonblocking descriptor.
                            let tun = unsafe { AsyncDevice::from_fd(fd) };
                            if profiles.has_changed()? || configs_changed(&overlays) {
                                apply_addresses(&overlays, None).await?;
                                continue;
                            }
                            match tun {
                                Ok(tun) => {
                                    apply_addresses(&overlays, Some(&plan)).await?;
                                    device = Some((tun, plan));
                                }
                                Err(error) => {
                                    apply_addresses(&overlays, None).await?;
                                    interface_error = Some(error.to_string());
                                }
                            }
                        }
                        Err(error) => interface_error = Some(error.to_string()),
                    }
                }
            }
            let include_peers = *peers.borrow_and_update();
            let ctx = StatusContext {
                selection_generation,
                tx_dropped: pending_tx.dropped.clone(),
                configs,
                installed: device.as_ref().map(|(_, plan)| plan.clone()),
                conflicts,
                interface_error,
                include_peers,
                refresh_generation,
            };
            if let Some(tx) = &status_tx {
                tx.send(ctx).map_err(|_| io::Error::other("status worker stopped"))?;
            } else {
                let (tx, rx) = watch::channel(ctx);
                let status_host = host.clone();
                let status_node = node.clone();
                status_task = Some(StatusTask(tokio::spawn(async move {
                    maintain_status(
                        rx,
                        |ctx, refresh| {
                            let status_node = status_node.clone();
                            async move { session_view(
                                &status_node, &ctx.configs, ctx.installed.as_ref(), &ctx.conflicts,
                                ctx.interface_error.as_deref(), ctx.include_peers, refresh,
                            ).await.map_err(|error| io::Error::other(error.to_string())) }
                        },
                        |encoded| {
                            let host = status_host.clone();
                            async move { tokio::task::spawn_blocking(move || host.publish(&encoded))
                                .await.map_err(io::Error::other)? }
                        },
                    ).await
                })));
                status_tx = Some(tx);
            }
            let status = status_tx.as_ref().expect("status sender initialized");
            // Keep one reservation future per blocked network across unrelated
            // reads. Dropping the map cancels all waiters before reconfiguration.
            let mut waiters = BTreeMap::new();
            loop {
                tokio::select! {
                    _ = status.closed() => return Err(io::Error::other("status worker stopped").into()),
                    changed = profiles.changed() => { changed?; break; }
                    _ = changes.recv() => break,
                    changed = peers.changed() => {
                        if changed.is_err() { return Ok(()); }
                        refresh_generation = refresh_generation.wrapping_add(1);
                        break;
                    }
                    received = async {
                        match device.as_ref() {
                            Some((tun, _)) => tun.recv(&mut buffer).await,
                            None => std::future::pending().await,
                        }
                    } => {
                        if profiles.has_changed()? || configs_changed(&overlays) {
                            pending_tx.clear();
                            break;
                        }
                        let (_, plan) = device.as_ref().expect("read requires an installed TUN");
                        let packet = &buffer[..received?];
                        if let Some((id, gateway)) = plan.route(packet) {
                            pending_tx.submit(id, &overlays[&id].sender, packet, gateway)?;
                        }
                    }
                    (index, permit) = std::future::poll_fn(|cx| {
                        pending_tx.poll_ready(|id| {
                            let waiter = waiters.entry(id).or_insert_with(|| {
                                Box::pin(overlays[&id].sender.reserve_enqueue())
                            });
                            waiter.as_mut().poll(cx)
                        })
                    }), if pending_tx.total != 0 => {
                        if profiles.has_changed()? || configs_changed(&overlays) {
                            pending_tx.clear();
                            break;
                        }
                        let (id, packet, gateway) = pending_tx.pop(index);
                        waiters.remove(&id);
                        permit?.send(packet, gateway);
                    }
                    Some((id, packet)) = packets.recv(), if pending_rx.is_none() => {
                        if profiles.has_changed()? || configs_changed(&overlays) { break; }
                        if let Some((tun, plan)) = &device
                            && packet.is_deliverable()
                            && packet_endpoints(packet.packet())
                                .is_some_and(|(_, destination)| plan.accepts_local_address(id, destination))
                        {
                            match tun.try_send(packet.packet()) {
                                Ok(size) if size == packet.packet().len() => {}
                                Ok(_) => return Err(io::Error::from(io::ErrorKind::WriteZero).into()),
                                Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => {
                                    pending_rx = Some((id, packet));
                                }
                                Err(error) => return Err(error.into()),
                            }
                        }
                    }
                    write = async {
                        let (tun, plan) = device.as_ref().expect("pending write requires TUN");
                        let (id, packet) = pending_rx.as_ref().expect("pending write present");
                        let valid = packet.is_deliverable()
                            && packet_endpoints(packet.packet())
                                .is_some_and(|(_, destination)| plan.accepts_local_address(*id, destination));
                        if !valid {
                            return Ok::<(), io::Error>(());
                        }
                        loop {
                            tokio::select! {
                                () = packet.invalidated() => return Ok(()),
                                ready = tun.writable() => ready?,
                            }
                            if !packet.is_deliverable() {
                                return Ok(());
                            }
                            match tun.try_send(packet.packet()) {
                                Ok(size) if size == packet.packet().len() => return Ok(()),
                                Ok(_) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
                                Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => continue,
                                Err(error) => return Err(error),
                            }
                        }
                    }, if pending_rx.is_some() && device.is_some() => {
                        write?;
                        pending_rx = None;
                    }
                }
            }
        }
    }
    .await;
    drop(status_tx);
    if let Some(mut task) = status_task {
        task.0.abort();
        let _ = (&mut task.0).await;
    }
    result
}

fn configs_changed(overlays: &BTreeMap<u64, Overlay>) -> bool {
    overlays
        .values()
        .any(|overlay| overlay.config.has_changed().unwrap_or(true))
}

fn network_view(
    id: u64,
    config: &Option<NetworkConfig>,
    installed: Option<&TunnelPlan>,
    interface_error: Option<&str>,
) -> Value {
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
    let addresses: Vec<_> = installed
        .into_iter()
        .flat_map(|plan| &plan.ip.addresses)
        .map(ToString::to_string)
        .collect();
    json!({
        "id": format!("{id:016x}"),
        "state": state,
        "name": config.as_ref().map(|config| &config.name),
        "authenticationUrl": config.as_ref().filter(|_| state == "AUTHENTICATION_REQUIRED")
            .map(|config| &config.authentication_url),
        "hostedOidcRequired": state == "AUTHENTICATION_REQUIRED" && config.as_ref()
            .is_some_and(|config| config.sso.as_ref().is_some_and(|sso| sso.oidc.is_some())),
        "hasInterface": installed.is_some(),
        "addresses": addresses,
        "error": interface_error,
    })
}

// A retained, authorized TUN can still forward packets after a failed
// replacement. Report its installed addresses AND the failed update. The UI
// already displays this error separately from the current interface status.
fn profile_interface_error(conflict: bool, interface_error: Option<&str>) -> Option<&str> {
    if conflict {
        Some("ROUTE_CONFLICT")
    } else {
        interface_error
    }
}

async fn session_view(
    node: &NodeHandle,
    configs: &BTreeMap<u64, Option<NetworkConfig>>,
    installed: Option<&SharedTunnel>,
    conflicts: &BTreeSet<u64>,
    interface_error: Option<&str>,
    include_peers: bool,
    refresh_addresses: bool,
) -> Result<Value, Box<dyn Error>> {
    let profiles: Vec<_> = configs
        .iter()
        .map(|(&id, config)| {
            let plan = installed.and_then(|installed| installed.0.get(&id));
            let error = profile_interface_error(conflicts.contains(&id), interface_error);
            network_view(id, config, plan, error)
        })
        .collect();
    // Keep authorization and TUN changes visible even when the peer query
    // fails. An unobserved or failed snapshot cannot confirm an empty list.
    let (observed, failed, peers) = if include_peers {
        match session_peers(node, refresh_addresses).await {
            Ok(peers) => (true, false, peers),
            Err(_) => (false, true, Vec::new()),
        }
    } else {
        (false, false, Vec::new())
    };
    Ok(json!({
        "nodeId": node.id().to_string(),
        "online": node.is_online().await?,
        "hasInterface": installed.is_some(),
        "profiles": profiles,
        "peersObserved": observed,
        "peersFailed": failed,
        "peers": peers,
    }))
}

async fn session_peers(
    node: &NodeHandle,
    refresh_addresses: bool,
) -> Result<Vec<Value>, Box<dyn Error>> {
    let peers = node.peers().await?;
    let names = if peers.is_empty() {
        Default::default()
    } else {
        node.peer_display_names(peers.iter().map(|peer| peer.id).collect())
            .await?
    };
    let addresses = if peers.is_empty() {
        Default::default()
    } else {
        node.peer_network_ips(peers.iter().map(|peer| peer.id.as_u64()).collect())
            .await?
    };
    let speed_networks = if peers.is_empty() {
        Default::default()
    } else {
        node.peer_speed_test_networks(peers.iter().map(|peer| peer.id.as_u64()).collect())
            .await?
    };
    if refresh_addresses {
        // Refresh missing addresses for already verified memberships. A lookup
        // on an unverified network requires the user to select the peer and network.
        node.request_missing_peer_network_ips(&speed_networks, &addresses)
            .await;
    }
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
                "speedTestNetworks": speed_networks.get(&peer.id.as_u64()).into_iter().flatten()
                    .map(|network| format!("{network:016x}")).collect::<Vec<_>>(),
                "networkIps": addresses.get(&peer.id.as_u64()).into_iter().flatten().map(|entry| {
                    json!({"networkId": format!("{:016x}", entry.network_id), "address": entry.address})
                }).collect::<Vec<_>>(),
            })
        })
        .collect();
    Ok(peers)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn congested_network_does_not_block_others_or_grow_unbounded() {
        let mut queue = PendingTx::default();
        for byte in 0..=TX_PER_NETWORK {
            queue.push(1, &[byte as u8], None);
        }
        assert_eq!(queue.dropped.load(Ordering::Relaxed), 1);
        queue.push(2, &[21], None);
        queue.push(2, &[22], None);
        queue.push(3, &[31], None);
        // Network 1 is full. The two writable networks make progress in turn.
        for (expected_id, expected_packet) in [(2, 21), (3, 31), (2, 22)] {
            let Poll::Ready((index, ())) = queue.poll_ready(|id| {
                if id == 1 {
                    Poll::Pending
                } else {
                    Poll::Ready(())
                }
            }) else {
                panic!("writable network starved");
            };
            let (id, packet, _) = queue.pop(index);
            assert_eq!((id, packet[0]), (expected_id, expected_packet));
        }
        for byte in 0..TX_PER_NETWORK {
            assert_eq!(queue.pop(0).1, [byte as u8]);
        }
        for id in 1..=TX_TOTAL + 1 {
            queue.push(id as u64, &[1], None);
        }
        assert_eq!(queue.total, TX_TOTAL);
        assert_eq!(queue.dropped.load(Ordering::Relaxed), 2);
        queue.clear();
        assert_eq!(queue.total, 0);
        assert!(queue.queues.is_empty());
    }

    #[tokio::test]
    async fn unchanged_observed_peer_snapshots_still_publish_a_heartbeat() {
        let (tx, rx) = watch::channel(StatusContext {
            selection_generation: 1,
            tx_dropped: Arc::default(),
            configs: BTreeMap::new(),
            installed: None,
            conflicts: BTreeSet::new(),
            interface_error: None,
            include_peers: true,
            refresh_generation: 1,
        });
        let mut sender = Some(tx);
        let mut refreshes = Vec::new();
        let mut writes = 0;
        let task = maintain_status(
            rx,
            |_, refresh| {
                refreshes.push(refresh);
                std::future::ready(Ok(json!({"peersObserved": true, "peers": []})))
            },
            |_| {
                writes += 1;
                if writes == 1 {
                    // Re-read the same snapshot without issuing another IP request.
                    sender.as_ref().unwrap().send_modify(|_| {});
                } else {
                    drop(sender.take());
                }
                std::future::ready(Ok(()))
            },
        );
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap();
        assert_eq!(refreshes, [true, false]);
        assert_eq!(writes, 2);
    }

    #[tokio::test]
    async fn status_retries_failed_snapshot_and_callback_with_the_latest_context() {
        let context = StatusContext {
            selection_generation: 1,
            tx_dropped: Arc::default(),
            configs: BTreeMap::new(),
            installed: None,
            conflicts: BTreeSet::new(),
            interface_error: None,
            include_peers: true,
            refresh_generation: 1,
        };
        let (tx, rx) = watch::channel(context);
        let mut sender = Some(tx);
        let mut reads = 0;
        let mut writes = 0;
        let task = maintain_status(
            rx,
            |_, refresh| {
                assert!(refresh);
                reads += 1;
                std::future::ready(if reads == 1 {
                    Err(io::Error::other("test snapshot"))
                } else {
                    Ok(json!({"online":true}))
                })
            },
            |encoded| {
                writes += 1;
                std::future::ready(if writes == 1 {
                    sender
                        .as_ref()
                        .unwrap()
                        .send_modify(|ctx| ctx.selection_generation += 1);
                    Err(io::Error::other("test host callback"))
                } else {
                    let view: Value = serde_json::from_str(&encoded).unwrap();
                    assert_eq!(view["selectionGeneration"], 2);
                    drop(sender.take());
                    Ok(())
                })
            },
        );
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap();
        assert_eq!((reads, writes), (3, 2));
    }

    #[test]
    fn retained_tunnel_does_not_hide_a_replacement_error() {
        let old = TunnelPlan {
            ip: ManagedIpPlan {
                mtu: 1400,
                addresses: vec!["10.1.0.2/16".parse().unwrap()],
                routes: Vec::new(),
            },
            dns: None,
        };
        let error = profile_interface_error(false, Some("replacement failed"));
        let status = network_view(1, &None, Some(&old), error);
        assert_eq!(status["error"], "replacement failed");
        assert_eq!(status["hasInterface"], true);
        assert_eq!(status["addresses"], json!(["10.1.0.2/16"]));
        assert_eq!(profile_interface_error(true, error), Some("ROUTE_CONFLICT"));
        assert_eq!(profile_interface_error(false, None), None);
    }

    #[test]
    fn identical_policy_selections_keep_distinct_generations() {
        let request = |generation| {
            selections(
                &json!({
                    "generation": generation,
                    "profiles": [{"id": "aabbccddee000001", "flags": 1}],
                })
                .to_string(),
            )
            .unwrap()
        };
        let (first, a) = request(1);
        let (second, b) = request(3);
        assert_eq!((first, second), (1, 3));
        assert!(a == b);
    }

    #[test]
    fn shared_tunnel_uses_longest_prefix_and_preserves_address_ownership() {
        let gateway: IpAddr = "10.2.0.1".parse().unwrap();
        let broad = TunnelPlan {
            ip: ManagedIpPlan {
                mtu: 1400,
                addresses: vec!["10.1.0.2/16".parse().unwrap()],
                routes: Vec::new(),
            },
            dns: None,
        };
        let narrow = TunnelPlan {
            ip: ManagedIpPlan {
                mtu: 1280,
                addresses: vec!["10.2.0.2/24".parse().unwrap()],
                routes: vec![rusttier::ManagedIpRoute {
                    target: "10.1.3.0/24".parse().unwrap(),
                    gateway: Some(gateway),
                    metric: 0,
                }],
            },
            dns: None,
        };
        let tunnel = SharedTunnel(BTreeMap::from([(1, broad), (2, narrow)]));
        assert_eq!(tunnel.json()["mtu"], 1280);
        assert_eq!(tunnel.json()["addresses"].as_array().unwrap().len(), 2);
        assert_eq!(tunnel.json()["routes"].as_array().unwrap().len(), 3);

        let mut packet = [0; 20];
        packet[0] = 0x45;
        packet[12..20].copy_from_slice(&[10, 2, 0, 2, 10, 1, 3, 4]);
        assert_eq!(tunnel.route(&packet), Some((2, Some(gateway))));
        packet[12..16].copy_from_slice(&[10, 1, 0, 2]);
        assert_eq!(tunnel.route(&packet), None);
        assert!(!tunnel.accepts_local_address(2, "10.1.0.2".parse().unwrap()));
        packet[16..20].copy_from_slice(&[10, 1, 4, 5]);
        assert_eq!(tunnel.route(&packet), Some((1, None)));
    }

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
