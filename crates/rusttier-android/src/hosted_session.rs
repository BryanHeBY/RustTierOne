//! Official hosted single-TUN session controller, route proposal engine, and management loop.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::error::Error;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::ThreadId;
use std::time::{Duration, Instant};

use rusttier::{
    DirectoryStateStore, IpSender, MoonDiagnosticError, MoonEndpoint, MoonSpeedTestTarget,
    MoonTcpStreams, MoonTransport, NetworkConfig, NetworkStatus, NodeHandle, NodeOptions,
    NodeRuntime, OwnedIpInbox, PeerMeasurementMode, PeerMeasurementObserver, PeerMeasurementResult,
    PeerSpeedTestError, PeerSpeedTestOptions, PeerSpeedTestPhase, PeerSpeedTestSupport,
    ReceivedIpPacket,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::net::TcpSocket;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;

use crate::hosted_bridge::HostedHost;
use crate::moon_paths::{self, ActiveStreams, MoonHost};
use crate::moons::hex_id;
use crate::wire::{Binding, Underlay};

const MAX_JSON_BYTES: usize = 65_536;
const MAX_RX_QUEUE: usize = 64;
const MAX_MANAGEMENT_REQUESTS: usize = 64;
const QUALIFICATION_TTL: Duration = Duration::from_secs(120);

#[derive(Clone)]
pub(super) struct HostedOwnedIpGate(Arc<RwLock<bool>>);

impl HostedOwnedIpGate {
    fn new() -> Self {
        Self(Arc::new(RwLock::new(true)))
    }

    fn retire(&self) {
        if let Ok(mut active) = self.0.write() {
            *active = false;
        }
    }

    #[cfg(feature = "hosted-service-ports")]
    pub(super) fn with_current<T>(&self, action: impl FnOnce() -> T) -> Option<T> {
        let active = self.0.read().ok()?;
        (*active).then(action)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct NetworkPolicy {
    managed: bool,
    global: bool,
    default_route: bool,
    dns: bool,
}

impl NetworkPolicy {
    fn from_flags(flags: i32) -> Self {
        Self {
            managed: flags & 1 != 0,
            global: flags & 2 != 0,
            default_route: flags & 4 != 0,
            dns: flags & 8 != 0,
        }
    }
}

#[derive(Deserialize)]
struct SelectionEntry {
    id: String,
    flags: i32,
}

#[derive(Deserialize)]
struct SelectionRequest {
    generation: i64,
    profiles: Vec<SelectionEntry>,
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct Prefix {
    address: IpAddr,
    len: u8,
}

impl Prefix {
    fn new(address: IpAddr, len: u8) -> Option<Self> {
        match address {
            IpAddr::V4(v4) if len <= 32 => {
                let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
                Some(Self {
                    address: IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask)),
                    len,
                })
            }
            IpAddr::V6(v6) if len <= 128 => {
                let mask = if len == 0 {
                    0
                } else {
                    u128::MAX << (128 - len)
                };
                Some(Self {
                    address: IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask)),
                    len,
                })
            }
            _ => None,
        }
    }

    fn contains(self, addr: IpAddr) -> bool {
        match (self.address, addr) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = if self.len == 0 {
                    0
                } else {
                    u32::MAX << (32 - self.len)
                };
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = if self.len == 0 {
                    0
                } else {
                    u128::MAX << (128 - self.len)
                };
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }

    fn cidr(self) -> String {
        format!("{}/{}", self.address, self.len)
    }
}

fn is_supported_private_prefix(address: IpAddr, len: u8) -> bool {
    match address {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            match octets[0] {
                10 => len >= 8,
                100 => len >= 10 && (64..=127).contains(&octets[1]),
                172 => len >= 12 && (16..=31).contains(&octets[1]),
                192 => len >= 16 && octets[1] == 168,
                _ => false,
            }
        }
        IpAddr::V6(v6) => {
            let octets = v6.octets();
            len >= 7 && (octets[0] & 0xfe) == 0xfc
        }
    }
}

#[derive(Clone, Eq, PartialEq)]
struct HostedSignedNetworkInfo {
    network: u64,
    revision: u64,
    assigned: Vec<String>,
    assigned_ipv4: BTreeSet<Ipv4Addr>,
    managed: Vec<(String, Option<String>)>,
}

#[derive(Clone, Eq, PartialEq)]
struct HostedNetworkPlan {
    addresses: Vec<(IpAddr, u8)>,
    routes: Vec<(Prefix, Option<IpAddr>)>,
    signed: HostedSignedNetworkInfo,
}

#[derive(Clone, Eq, PartialEq)]
struct HostedRoutePlan {
    mtu: u16,
    networks: BTreeMap<u64, HostedNetworkPlan>,
}

impl HostedRoutePlan {
    fn build(
        configs: &BTreeMap<u64, Option<NetworkConfig>>,
        policies: &BTreeMap<u64, NetworkPolicy>,
    ) -> Option<Self> {
        let mut networks = BTreeMap::new();
        let mut seen_addresses = BTreeSet::new();
        let mut seen_prefixes = BTreeSet::new();
        let mut min_mtu = u16::MAX;
        for (&id, config) in configs {
            let Some(config) = config.as_ref() else {
                continue;
            };
            if !policies.get(&id).is_some_and(|p| p.managed)
                || config.status != NetworkStatus::Ok
                || config.public
            {
                continue;
            }
            let Ok(mtu) = u16::try_from(config.mtu) else {
                continue;
            };
            if !(40..=u16::MAX).contains(&mtu) {
                continue;
            }
            let addresses: Vec<(IpAddr, u8)> = config
                .assigned_addresses
                .iter()
                .filter(|prefix| is_supported_private_prefix(prefix.address, prefix.prefix_len))
                .map(|prefix| (prefix.address, prefix.prefix_len))
                .collect();
            if addresses.is_empty() {
                continue;
            }
            let mut routes = Vec::new();
            let mut managed_meta = Vec::new();
            let mut assigned_meta = Vec::new();
            let mut assigned_ipv4 = BTreeSet::new();
            for &(addr, len) in &addresses {
                assigned_meta.push(format!("{addr}/{len}"));
                if let IpAddr::V4(v4) = addr {
                    assigned_ipv4.insert(v4);
                }
                if let Some(prefix) = Prefix::new(addr, len) {
                    routes.push((prefix, None));
                }
            }
            for route in &config.routes {
                if route.target.prefix_len == 0
                    || !is_supported_private_prefix(route.target.address, route.target.prefix_len)
                {
                    continue;
                }
                if !addresses
                    .iter()
                    .any(|(addr, _)| addr.is_ipv4() == route.target.address.is_ipv4())
                {
                    continue;
                }
                let Some(prefix) = Prefix::new(route.target.address, route.target.prefix_len)
                else {
                    continue;
                };
                if route
                    .via
                    .is_some_and(|via| via.is_ipv4() != prefix.address.is_ipv4())
                {
                    continue;
                }
                routes.push((prefix, route.via));
                managed_meta.push((prefix.cidr(), route.via.map(|ip| ip.to_string())));
            }
            let network_prefixes: BTreeSet<_> = routes.iter().map(|(prefix, _)| *prefix).collect();
            if !network_prefixes.is_disjoint(&seen_prefixes)
                || addresses
                    .iter()
                    .any(|(addr, _)| seen_addresses.contains(addr))
            {
                continue;
            }
            seen_addresses.extend(addresses.iter().map(|(addr, _)| *addr));
            seen_prefixes.extend(network_prefixes);
            min_mtu = min_mtu.min(mtu);
            networks.insert(
                id,
                HostedNetworkPlan {
                    addresses,
                    routes,
                    signed: HostedSignedNetworkInfo {
                        network: id,
                        revision: config.revision,
                        assigned: assigned_meta,
                        assigned_ipv4,
                        managed: managed_meta,
                    },
                },
            );
        }
        (!networks.is_empty()).then_some(Self {
            mtu: min_mtu,
            networks,
        })
    }

    fn encode_json(&self, route_handle: i64, selection: i64, physical_network: i64) -> String {
        let addresses: Vec<String> = self
            .networks
            .values()
            .flat_map(|n| n.addresses.iter().map(|(a, len)| format!("{a}/{len}")))
            .collect();
        let routes: BTreeSet<String> = self
            .networks
            .values()
            .flat_map(|n| n.routes.iter().map(|(p, _)| p.cidr()))
            .collect();
        let signed_networks: Vec<Value> = self
            .networks
            .values()
            .map(|n| {
                let managed: Vec<Value> = n
                    .signed
                    .managed
                    .iter()
                    .map(|(destination, via)| json!({ "destination": destination, "via": via }))
                    .collect();
                json!({
                    "network": format!("{:016x}", n.signed.network),
                    "revision": n.signed.revision.to_string(),
                    "assigned": n.signed.assigned,
                    "managed": managed,
                })
            })
            .collect();
        json!({
            "routeHandle": route_handle,
            "selection": selection,
            "physicalNetwork": physical_network,
            "plan": {
                "mtu": self.mtu,
                "addresses": addresses,
                "routes": routes,
                "dns": Value::Null,
                "signedNetworks": signed_networks,
            }
        })
        .to_string()
    }

    fn route(&self, packet: &[u8]) -> Option<(u64, Option<IpAddr>)> {
        let (source, destination) = packet_endpoints(packet)?;
        let (id, _, via) = self
            .networks
            .iter()
            .flat_map(|(&id, plan)| {
                plan.routes
                    .iter()
                    .map(move |(prefix, via)| (id, *prefix, *via))
            })
            .filter(|(_, prefix, _)| prefix.contains(destination))
            .max_by_key(|(_, prefix, _)| prefix.len)?;
        self.accepts_local_address(id, source).then_some((id, via))
    }

    fn accepts_local_address(&self, id: u64, local: IpAddr) -> bool {
        self.networks.contains_key(&id)
            && !self.networks.iter().any(|(&owner, plan)| {
                owner != id && plan.addresses.iter().any(|(addr, _)| *addr == local)
            })
    }

    fn local_addresses(&self, id: u64) -> Vec<rusttier::AddressPrefix> {
        self.networks
            .get(&id)
            .map(|plan| {
                plan.addresses
                    .iter()
                    .map(|&(address, prefix_len)| rusttier::AddressPrefix {
                        address,
                        prefix_len,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }
}

fn packet_endpoints(packet: &[u8]) -> Option<(IpAddr, IpAddr)> {
    match packet.first()? >> 4 {
        4 => {
            let addr = |start| {
                <[u8; 4]>::try_from(packet.get(start..start + 4)?)
                    .ok()
                    .map(|bytes| IpAddr::V4(Ipv4Addr::from(bytes)))
            };
            Some((addr(12)?, addr(16)?))
        }
        6 => {
            let addr = |start| {
                <[u8; 16]>::try_from(packet.get(start..start + 16)?)
                    .ok()
                    .map(|bytes| IpAddr::V6(Ipv6Addr::from(bytes)))
            };
            Some((addr(8)?, addr(24)?))
        }
        _ => None,
    }
}

struct ActiveProposal {
    route_handle: i64,
    selection: i64,
    physical_network: i64,
    plan: HostedRoutePlan,
    acknowledged: bool,
    transport_local: Option<Ipv4Addr>,
    gate: HostedOwnedIpGate,
}

impl ActiveProposal {
    fn retire(&mut self) {
        self.acknowledged = false;
        self.transport_local = None;
        self.gate.retire();
    }
}

struct QualificationGrant {
    token: i64,
    epoch: i64,
    binding: i64,
    target: MoonTargetKey,
    expires_at: Instant,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct MoonTargetKey {
    world: String,
    revision: String,
    root: String,
    endpoint: String,
    network: String,
}

impl MoonTargetKey {
    fn from_json(value: &Value) -> Option<Self> {
        Some(Self {
            world: value.get("world")?.as_str()?.to_owned(),
            revision: value.get("revision")?.as_str()?.to_owned(),
            root: value.get("root")?.as_str()?.to_owned(),
            endpoint: value.get("endpoint")?.as_str()?.to_owned(),
            network: value.get("network")?.as_str()?.to_owned(),
        })
    }

    fn json(&self) -> Value {
        json!({
            "world": self.world,
            "revision": self.revision,
            "root": self.root,
            "endpoint": self.endpoint,
            "network": self.network,
        })
    }

    fn parse(&self) -> Option<(u64, u64, u64, MoonEndpoint, u64)> {
        let world = hex_id(&self.world, 16).ok()?;
        let revision = self.revision.parse::<u64>().ok()?;
        let root = hex_id(&self.root, 10).ok()?;
        let endpoint = self.endpoint.parse::<MoonEndpoint>().ok()?;
        let network = hex_id(&self.network, 16).ok()?;
        Some((world, revision, root, endpoint, network))
    }
}

struct ActiveManagementRequest {
    epoch: i64,
    cancel: watch::Sender<bool>,
}

struct SharedState {
    stopped: bool,
    worker_thread: Option<ThreadId>,
    inbox: Option<Arc<OwnedIpInbox>>,
    node: Option<NodeHandle>,
    senders: BTreeMap<u64, IpSender>,
    active: Option<ActiveProposal>,
    selection_id: i64,
    management_epoch: i64,
    active_requests: BTreeMap<i64, ActiveManagementRequest>,
    qualifications: BTreeMap<i64, QualificationGrant>,
    rx_queue: VecDeque<(u64, ReceivedIpPacket)>,
}

impl SharedState {
    fn retire_active(&mut self) -> Option<Arc<OwnedIpInbox>> {
        if let Some(mut old) = self.active.take() {
            old.retire();
        }
        self.rx_queue.clear();
        let inbox = self.inbox.clone();
        if let Some(ref inbox) = inbox {
            inbox.advance();
        }
        inbox
    }

    fn bump_management_epoch(&mut self) -> Vec<(i64, i64)> {
        let retired: Vec<(i64, i64)> = std::mem::take(&mut self.active_requests)
            .into_iter()
            .map(|(token, entry)| {
                let _ = entry.cancel.send(true);
                (token, entry.epoch)
            })
            .collect();
        self.qualifications.clear();
        if !self.stopped {
            self.management_epoch = self.management_epoch.saturating_add(1).max(1);
        } else {
            self.management_epoch = 0;
        }
        retired
    }
}

pub(super) struct HostedSessionHandle {
    host: Arc<HostedHost>,
    responder: bool,
    next_route: AtomicI64,
    next_token: AtomicI64,
    stopped: AtomicBool,
    active_watch: watch::Sender<bool>,
    refresh_watch: watch::Sender<()>,
    ack_watch: watch::Sender<u64>,
    profiles_watch: watch::Sender<BTreeMap<u64, NetworkPolicy>>,
    mgmt_tx: Mutex<Option<mpsc::Sender<ManagementCommand>>>,
    state: Mutex<SharedState>,
}

struct ManagementCommand {
    epoch: i64,
    token: i64,
    request: Value,
    cancel: watch::Receiver<bool>,
}

impl HostedSessionHandle {
    pub(super) fn new(host: Arc<HostedHost>, responder: bool) -> Self {
        let (active_watch, _) = watch::channel(true);
        let (refresh_watch, _) = watch::channel(());
        let (ack_watch, _) = watch::channel(0u64);
        let (profiles_watch, _) = watch::channel(BTreeMap::new());
        Self {
            host,
            responder,
            next_route: AtomicI64::new(1),
            next_token: AtomicI64::new(1),
            stopped: AtomicBool::new(false),
            active_watch,
            refresh_watch,
            ack_watch,
            profiles_watch,
            mgmt_tx: Mutex::new(None),
            state: Mutex::new(SharedState {
                stopped: false,
                worker_thread: None,
                inbox: None,
                node: None,
                senders: BTreeMap::new(),
                active: None,
                selection_id: 1,
                management_epoch: 1,
                active_requests: BTreeMap::new(),
                qualifications: BTreeMap::new(),
                rx_queue: VecDeque::new(),
            }),
        }
    }

    #[cfg(feature = "hosted-service-ports")]
    pub(super) fn owned_ip_inbox(&self) -> Option<Arc<OwnedIpInbox>> {
        self.state.lock().ok()?.inbox.clone()
    }

    #[cfg(feature = "hosted-service-ports")]
    pub(super) fn node_handle_external(&self) -> Option<NodeHandle> {
        let state = self.state.lock().ok()?;
        if state.worker_thread == Some(std::thread::current().id()) {
            return None;
        }
        state.node.clone()
    }

    pub(super) fn owned_ip_gate(
        &self,
        route: i64,
        network: u64,
        entrance: Ipv4Addr,
    ) -> Option<HostedOwnedIpGate> {
        let state = self.state.lock().ok()?;
        if state.stopped {
            return None;
        }
        let active = state.active.as_ref()?;
        if active.route_handle != route || !active.acknowledged || active.transport_local.is_none()
        {
            return None;
        }
        let info = active.plan.networks.get(&network)?;
        if !info.signed.assigned_ipv4.contains(&entrance) {
            return None;
        }
        Some(active.gate.clone())
    }

    fn publish_retired(&self, retired: Vec<(i64, i64)>) {
        for (token, epoch) in retired {
            let encoded = json!({
                "token": token.to_string(),
                "epoch": epoch.to_string(),
                "state": "retired",
            })
            .to_string();
            let _ = self.host.publish_management(&encoded);
        }
    }

    pub(super) fn replace_profiles(&self, encoded: &str) -> Option<String> {
        if self.stopped.load(Ordering::Acquire) || encoded.len() > MAX_JSON_BYTES {
            return None;
        }
        let parsed: SelectionRequest = serde_json::from_str(encoded).ok()?;
        let mut unsupported = Vec::new();
        let mut desired = BTreeMap::new();
        for profile in parsed.profiles {
            let id = hex_id(&profile.id, 16).ok()?;
            let policy = NetworkPolicy::from_flags(profile.flags);
            if policy.global || policy.default_route || policy.dns {
                unsupported.push(json!({
                    "network": format!("{id:016x}"),
                    "global": policy.global,
                    "defaultRoute": policy.default_route,
                    "dns": policy.dns,
                }));
            }
            desired.insert(
                id,
                NetworkPolicy {
                    managed: policy.managed,
                    global: false,
                    default_route: false,
                    dns: false,
                },
            );
        }
        let retired = {
            let mut state = self.state.lock().ok()?;
            if state.stopped {
                return None;
            }
            state.selection_id = parsed
                .generation
                .max(state.selection_id.saturating_add(1))
                .max(1);
            state.retire_active();
            state.bump_management_epoch()
        };
        self.publish_retired(retired);
        self.ack_watch.send_modify(|n| *n = n.wrapping_add(1));
        self.profiles_watch.send_replace(desired);
        let _ = self.host.hosted_changed();
        Some(json!({ "unsupported": unsupported }).to_string())
    }

    pub(super) fn route_proposal(&self) -> Option<String> {
        let state = self.state.lock().ok()?;
        if state.stopped {
            return None;
        }
        let active = state.active.as_ref()?;
        Some(active.plan.encode_json(
            active.route_handle,
            active.selection,
            active.physical_network,
        ))
    }

    pub(super) fn management_epoch(&self) -> i64 {
        self.state
            .lock()
            .ok()
            .filter(|state| !state.stopped)
            .map_or(0, |state| state.management_epoch)
    }

    pub(super) fn request_management(&self, epoch: i64, encoded: String) -> i64 {
        if epoch <= 0 || encoded.len() > MAX_JSON_BYTES || self.stopped.load(Ordering::Acquire) {
            return 0;
        }
        let Ok(request) = serde_json::from_str::<Value>(&encoded) else {
            return 0;
        };
        let tx = {
            let Ok(guard) = self.mgmt_tx.lock() else {
                return 0;
            };
            guard.clone()
        };
        let Some(tx) = tx else {
            return 0;
        };
        let token = self.next_token.fetch_add(1, Ordering::Relaxed);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        {
            let Ok(mut state) = self.state.lock() else {
                return 0;
            };
            if state.stopped
                || state.management_epoch != epoch
                || state.active_requests.len() >= MAX_MANAGEMENT_REQUESTS
            {
                return 0;
            }
            state.active_requests.insert(
                token,
                ActiveManagementRequest {
                    epoch,
                    cancel: cancel_tx,
                },
            );
        }
        if tx
            .try_send(ManagementCommand {
                epoch,
                token,
                request,
                cancel: cancel_rx,
            })
            .is_err()
        {
            if let Ok(mut state) = self.state.lock() {
                state.active_requests.remove(&token);
            }
            return 0;
        }
        token
    }

    pub(super) fn cancel_management(&self, epoch: i64, token: i64) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        if state.stopped || state.management_epoch != epoch {
            return false;
        }
        if let Some(entry) = state.active_requests.remove(&token) {
            let _ = entry.cancel.send(true);
            true
        } else {
            false
        }
    }

    pub(super) fn acknowledge(
        &self,
        route: i64,
        selection: i64,
        physical: i64,
        verdict: i32,
    ) -> bool {
        let (accepted, inbox_to_advance) = {
            let Ok(mut state) = self.state.lock() else {
                return false;
            };
            if state.stopped {
                return false;
            }
            let Some(active) = state.active.as_mut() else {
                return false;
            };
            if active.route_handle != route
                || active.selection != selection
                || active.physical_network != physical
            {
                return false;
            }
            if verdict == 1 {
                active.acknowledged = true;
                (true, None)
            } else {
                active.retire();
                (false, state.inbox.clone())
            }
        };
        if let Some(inbox) = inbox_to_advance {
            inbox.advance();
        }
        self.ack_watch.send_modify(|n| *n = n.wrapping_add(1));
        accepted
    }

    pub(super) fn acknowledge_transport(
        &self,
        route: i64,
        selection: i64,
        physical: i64,
        local: Ipv4Addr,
    ) -> bool {
        if !is_supported_private_prefix(IpAddr::V4(local), 32) {
            return false;
        }
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        if state.stopped {
            return false;
        }
        let Some(active) = state.active.as_mut() else {
            return false;
        };
        if active.route_handle != route
            || active.selection != selection
            || active.physical_network != physical
            || !active.acknowledged
        {
            return false;
        }
        active.transport_local = Some(local);
        true
    }

    pub(super) fn private_peer_credential(
        &self,
        route: i64,
        network: u64,
        member: u64,
    ) -> Option<String> {
        let (node, selection, physical, revision) = {
            let state = self.state.lock().ok()?;
            if state.stopped || state.worker_thread == Some(std::thread::current().id()) {
                return None;
            }
            let active = state.active.as_ref()?;
            if active.route_handle != route || !active.acknowledged {
                return None;
            }
            let info = active.plan.networks.get(&network)?;
            (
                state.node.clone()?,
                active.selection,
                active.physical_network,
                info.signed.revision,
            )
        };
        let ipv4 = node.hosted_peer_ipv4(member, network, revision)?;
        Some(
            json!({
                "generation": route,
                "selection": selection,
                "physicalNetwork": physical,
                "network": format!("{network:016x}"),
                "member": format!("{member:010x}"),
                "ipv4": ipv4.to_string(),
            })
            .to_string(),
        )
    }

    pub(super) fn submit(&self, route: i64, packet: Vec<u8>) -> i32 {
        let (sender, gateway) = {
            let Ok(state) = self.state.lock() else {
                return -1;
            };
            if state.stopped {
                return -1;
            }
            let Some(active) = state.active.as_ref() else {
                return -1;
            };
            if active.route_handle != route || !active.acknowledged {
                return -1;
            }
            if packet.len() > usize::from(active.plan.mtu) {
                return -2;
            }
            let Some((id, gateway)) = active.plan.route(&packet) else {
                return -2;
            };
            let Some(sender) = state.senders.get(&id).cloned() else {
                return -1;
            };
            (sender, gateway)
        };
        match sender.enqueue(packet, gateway) {
            Ok(()) => 1,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => 0,
            Err(_) => -1,
        }
    }

    pub(super) fn write_next(&self, route: i64) -> i32 {
        let packet = loop {
            let Ok(mut state) = self.state.lock() else {
                return -1;
            };
            let state = &mut *state;
            if state.stopped {
                return -1;
            }
            let Some(active) = state.active.as_ref() else {
                return -1;
            };
            if active.route_handle != route || !active.acknowledged {
                return -1;
            }
            let Some((id, candidate)) = state.rx_queue.pop_front() else {
                return 0;
            };
            if candidate.is_deliverable()
                && packet_endpoints(candidate.packet())
                    .is_some_and(|(_, dst)| active.plan.accepts_local_address(id, dst))
            {
                break candidate;
            }
        };
        if !packet.is_deliverable() {
            return -2;
        }
        let expected = packet.packet().len();
        match self.host.write_hosted_packet(packet.packet()) {
            Ok(written) if written as usize == expected => written,
            _ => -2,
        }
    }

    pub(super) fn refresh(&self) -> bool {
        if self.stopped.load(Ordering::Acquire) {
            return false;
        }
        let retired = {
            let Ok(mut state) = self.state.lock() else {
                return false;
            };
            if state.stopped {
                return false;
            }
            state.retire_active();
            state.bump_management_epoch()
        };
        self.publish_retired(retired);
        self.ack_watch.send_modify(|n| *n = n.wrapping_add(1));
        self.refresh_watch.send_replace(());
        let _ = self.host.hosted_changed();
        true
    }

    pub(super) fn revoke(&self, route: i64) -> bool {
        let retired = {
            let Ok(mut state) = self.state.lock() else {
                return false;
            };
            let matches = state
                .active
                .as_ref()
                .is_some_and(|active| active.route_handle == route);
            if !matches {
                return false;
            }
            state.retire_active();
            state.bump_management_epoch()
        };
        self.publish_retired(retired);
        self.ack_watch.send_modify(|n| *n = n.wrapping_add(1));
        let _ = self.host.hosted_changed();
        true
    }

    pub(super) fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        self.active_watch.send_replace(false);
        self.mark_stopped();
    }

    pub(super) fn mark_stopped(&self) {
        self.stopped.store(true, Ordering::Release);
        if let Ok(mut tx) = self.mgmt_tx.lock() {
            tx.take();
        }
        let retired = {
            let Ok(mut state) = self.state.lock() else {
                return;
            };
            state.stopped = true;
            state.senders.clear();
            state.node = None;
            state.retire_active();
            state.bump_management_epoch()
        };
        self.publish_retired(retired);
    }

    fn install_proposal(&self, plan: Option<HostedRoutePlan>, physical_network: i64) {
        let changed = {
            let Ok(mut state) = self.state.lock() else {
                return;
            };
            if state.stopped {
                return;
            }
            let same = match (&state.active, &plan) {
                (Some(current), Some(next)) => {
                    current.selection == state.selection_id
                        && current.physical_network == physical_network
                        && current.plan == *next
                }
                (None, None) => true,
                _ => false,
            };
            if same {
                return;
            }
            state.retire_active();
            if let Some(plan) = plan {
                let route_handle = self.next_route.fetch_add(1, Ordering::Relaxed);
                state.active = Some(ActiveProposal {
                    route_handle,
                    selection: state.selection_id,
                    physical_network,
                    plan,
                    acknowledged: false,
                    transport_local: None,
                    gate: HostedOwnedIpGate::new(),
                });
            }
            true
        };
        if changed {
            self.ack_watch.send_modify(|n| *n = n.wrapping_add(1));
            let _ = self.host.hosted_changed();
        }
    }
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
    {
        let mut state = handle.state.lock().unwrap();
        state.worker_thread = Some(std::thread::current().id());
        state.inbox = Some(inbox.clone());
        state.node = Some(node.clone());
    }
    *handle.mgmt_tx.lock().unwrap() = Some(mgmt_tx);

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
        let drive_tunnel = tunnel(&handle, &node, &mut profiles_rx, &binding_rx);
        let drive_mgmt = manage_requests(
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

async fn tunnel(
    handle: &Arc<HostedSessionHandle>,
    node: &NodeHandle,
    profiles: &mut watch::Receiver<BTreeMap<u64, NetworkPolicy>>,
    bindings: &watch::Receiver<Arc<Binding>>,
) -> Result<(), Box<dyn Error>> {
    let mut overlays = BTreeMap::<u64, Overlay>::new();
    let mut applied_addresses = BTreeMap::<u64, Vec<rusttier::AddressPrefix>>::new();
    let mut current_policies = BTreeMap::new();
    let (change_tx, mut changes) = mpsc::channel::<()>(1);
    let (rx_tx, mut rx_rx) = mpsc::channel::<(u64, ReceivedIpPacket)>(MAX_RX_QUEUE);
    let mut status_tick = tokio::time::interval(Duration::from_secs(2));
    status_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_status = Value::Null;
    let mut binding_watch = bindings.clone();
    let mut ack_rx = handle.ack_watch.subscribe();

    loop {
        let desired = profiles.borrow_and_update().clone();
        if current_policies != desired {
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
                let rx_tx = rx_tx.clone();
                let reader = tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            biased;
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
                                let _ = rx_tx.try_send((id, packet));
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
            current_policies = desired;
        }

        let configs: BTreeMap<u64, Option<NetworkConfig>> = overlays
            .iter_mut()
            .map(|(&id, overlay)| (id, overlay.config.borrow_and_update().clone()))
            .collect();
        ack_rx.borrow_and_update();
        let binding_id = binding_watch.borrow_and_update().id();
        let plan = HostedRoutePlan::build(&configs, &current_policies);
        handle.install_proposal(plan, binding_id);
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

        let status = build_status(node, handle, &configs).await?;
        if status != last_status {
            let encoded = status.to_string();
            let host = handle.host.clone();
            let _ = tokio::task::spawn_blocking(move || host.publish_status(&encoded)).await;
            last_status = status;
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
                Some((id, packet)) = rx_rx.recv() => {
                    let notify = {
                        let mut state = handle.state.lock().unwrap();
                        if state.rx_queue.len() < MAX_RX_QUEUE {
                            state.rx_queue.push_back((id, packet));
                            true
                        } else {
                            false
                        }
                    };
                    if notify {
                        let _ = handle.host.hosted_changed();
                    }
                }
                _ = status_tick.tick() => {
                    let status = build_status(node, handle, &configs).await?;
                    if status != last_status {
                        let encoded = status.to_string();
                        let host = handle.host.clone();
                        let _ = tokio::task::spawn_blocking(move || host.publish_status(&encoded)).await;
                        last_status = status;
                    }
                }
            }
        }
    }
}

async fn build_status(
    node: &NodeHandle,
    handle: &HostedSessionHandle,
    configs: &BTreeMap<u64, Option<NetworkConfig>>,
) -> Result<Value, Box<dyn Error>> {
    let (selection_generation, active_route) = {
        let state = handle.state.lock().unwrap();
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
    Ok(json!({
        "nodeId": node.id().to_string(),
        "online": node.is_online().await?,
        "hasInterface": active_route.is_some(),
        "selectionGeneration": selection_generation,
        "profiles": profiles,
        "peersObserved": false,
        "peers": [],
    }))
}

async fn manage_requests(
    handle: Arc<HostedSessionHandle>,
    node: NodeHandle,
    streams: MoonTcpStreams,
    bindings: watch::Receiver<Arc<Binding>>,
    mut rx: mpsc::Receiver<ManagementCommand>,
) {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            cmd = rx.recv() => {
                let Some(cmd) = cmd else {
                    break;
                };
                let handle = handle.clone();
                let node = node.clone();
                let streams = streams.clone();
                let bindings = bindings.clone();
                tasks.spawn(async move {
                    let result = execute_management(
                        &handle,
                        &node,
                        &streams,
                        &bindings,
                        cmd.epoch,
                        cmd.token,
                        cmd.request,
                        cmd.cancel,
                    )
                    .await;
                    let mut state = handle.state.lock().unwrap();
                    state.active_requests.remove(&cmd.token);
                    drop(state);
                    if let Some(reply) = result {
                        let _ = handle.host.publish_management(&reply.to_string());
                    }
                });
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }
    tasks.abort_all();
}

#[allow(clippy::too_many_arguments)]
fn encode_peers_reply(
    epoch: i64,
    token: i64,
    node_id: &str,
    online: bool,
    peers: &[rusttier::PeerInfo],
    names: &BTreeMap<u64, rusttier::DisplayedPeerName>,
    addresses: &BTreeMap<u64, Vec<rusttier::PeerNetworkIp>>,
    speed_networks: &BTreeMap<u64, Vec<u64>>,
) -> Value {
    let entries: Vec<Value> = peers
        .iter()
        .map(|peer| {
            let direct = peer
                .paths
                .iter()
                .any(|path| path.preferred && !path.expired);
            let paths: Vec<Value> = peer
                .paths
                .iter()
                .map(|path| json!({ "preferred": path.preferred, "expired": path.expired }))
                .collect();
            json!({
                "id": peer.id.to_string(),
                "name": names.get(&peer.id.as_u64()).map(|n| &n.name),
                "role": format!("{:?}", peer.role),
                "latency": peer.latency_ms,
                "latencyMs": peer.latency_ms,
                "direct": direct,
                "paths": paths,
                "speedTestNetworks": speed_networks
                    .get(&peer.id.as_u64())
                    .into_iter()
                    .flatten()
                    .map(|n| format!("{n:016x}"))
                    .collect::<Vec<_>>(),
                "networkIps": addresses
                    .get(&peer.id.as_u64())
                    .into_iter()
                    .flatten()
                    .map(|e| json!({
                        "networkId": format!("{:016x}", e.network_id),
                        "address": e.address,
                    }))
                    .collect::<Vec<_>>(),
            })
        })
        .collect();
    json!({
        "kind": "peers",
        "epoch": epoch.to_string(),
        "token": token.to_string(),
        "state": if peers.is_empty() { "empty" } else { "observed" },
        "nodeId": node_id,
        "online": online,
        "peers": entries,
    })
}

fn encode_moons_reply(epoch: i64, token: i64, moons: Vec<rusttier::ManagedMoon>) -> Value {
    let entries: Vec<Value> = moons
        .into_iter()
        .map(|moon| {
            let roots: Vec<Value> = moon
                .definition
                .iter()
                .flat_map(|def| def.roots.iter().map(move |root| (def, root)))
                .map(|(def, root)| {
                    let id = root.public_identity.split(':').next().unwrap_or_default();
                    let endpoints: BTreeSet<String> = root
                        .stable_endpoints
                        .iter()
                        .copied()
                        .map(MoonEndpoint::udp)
                        .chain(
                            root.node_address()
                                .and_then(|id| def.extended_endpoints.get(&id))
                                .into_iter()
                                .flatten()
                                .cloned(),
                        )
                        .map(|e| e.to_string())
                        .collect();
                    json!({ "id": id, "endpoints": endpoints })
                })
                .collect();
            json!({
                "id": format!("{:016x}", moon.id),
                "seed": moon.seed.map(|id| format!("{id:010x}")),
                "name": moon.name,
                "waiting": moon.definition.is_none(),
                "directRootPath": moon.direct_root_path,
                "revision": moon.definition.as_ref().map(|def| def.timestamp),
                "roots": roots,
            })
        })
        .collect();
    json!({
        "kind": "moons",
        "epoch": epoch.to_string(),
        "token": token.to_string(),
        "state": "moons",
        "entries": entries,
    })
}

fn encode_moon_mutation_reply(
    kind: &str,
    epoch: i64,
    token: i64,
    world: &str,
    err: Option<String>,
) -> Value {
    json!({
        "kind": kind,
        "epoch": epoch.to_string(),
        "token": token.to_string(),
        "state": if err.is_none() { "applied" } else { "error" },
        "world": world,
        "error": err,
    })
}

fn encode_moon_diagnostics_reply(epoch: i64, token: i64) -> Value {
    json!({
        "kind": "moon_diagnostics",
        "epoch": epoch.to_string(),
        "token": token.to_string(),
        "state": "supported",
        "version": 1,
        "terminalReceipts": 1,
        "concurrentReads": 1,
        "liveProgress": 1,
        "probeReceipts": 0,
        "phaseReceipts": 0,
    })
}

#[allow(clippy::too_many_arguments)]
async fn execute_management(
    handle: &Arc<HostedSessionHandle>,
    node: &NodeHandle,
    streams: &MoonTcpStreams,
    bindings: &watch::Receiver<Arc<Binding>>,
    epoch: i64,
    token: i64,
    request: Value,
    mut cancel: watch::Receiver<bool>,
) -> Option<Value> {
    if *cancel.borrow() || handle.management_epoch() != epoch {
        return None;
    }
    let kind = request.get("kind")?.as_str()?;
    let epoch_str = epoch.to_string();
    let token_str = token.to_string();
    match kind {
        "peers" => {
            let peers = node.peers().await.ok()?;
            let ids: Vec<_> = peers.iter().map(|p| p.id).collect();
            let raw_ids: Vec<_> = peers.iter().map(|p| p.id.as_u64()).collect();
            let names = node.peer_display_names(ids).await.unwrap_or_default();
            let addresses = node
                .peer_network_ips(raw_ids.clone())
                .await
                .unwrap_or_default();
            let speed_networks = node
                .peer_speed_test_networks(raw_ids)
                .await
                .unwrap_or_default();
            let online = node.is_online().await.unwrap_or(false);
            Some(encode_peers_reply(
                epoch,
                token,
                &node.id().to_string(),
                online,
                &peers,
                &names,
                &addresses,
                &speed_networks,
            ))
        }
        "moons" => {
            let moons = node.managed_moons().await.ok()?;
            Some(encode_moons_reply(epoch, token, moons))
        }
        "apply" => {
            let world = request
                .get("world")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let err = match hex_id(world, 16) {
                Ok(world_id) => {
                    let seed = request
                        .get("seed")
                        .and_then(Value::as_str)
                        .map(|s| hex_id(s, 10))
                        .transpose();
                    let definition = request
                        .get("definition")
                        .and_then(Value::as_str)
                        .map(hex::decode)
                        .transpose()
                        .map_err(|e| e.to_string());
                    let name = request
                        .get("name")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned);
                    match (seed, definition) {
                        (Ok(seed), Ok(definition)) => node
                            .configure_moon(world_id, seed, name, definition)
                            .await
                            .err()
                            .map(|e| e.to_string()),
                        (Err(e), _) | (_, Err(e)) => Some(e),
                    }
                }
                Err(e) => Some(e),
            };
            Some(encode_moon_mutation_reply(
                "apply", epoch, token, world, err,
            ))
        }
        "deorbit" => {
            let world = request
                .get("world")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let err = match hex_id(world, 16) {
                Ok(world_id) => node.deorbit(world_id).await.err().map(|e| e.to_string()),
                Err(e) => Some(e),
            };
            Some(encode_moon_mutation_reply(
                "deorbit", epoch, token, world, err,
            ))
        }
        "moon_diagnostics" => Some(encode_moon_diagnostics_reply(epoch, token)),
        "probe_moon" => {
            let target = MoonTargetKey::from_json(request.get("target")?)?;
            let record_stages = request.get("probeReceipt").and_then(Value::as_u64) == Some(1);
            Some(
                handle_probe_moon(
                    handle,
                    node,
                    streams,
                    bindings,
                    epoch,
                    token,
                    target,
                    record_stages,
                    &mut cancel,
                )
                .await,
            )
        }
        "qualify_moon_speed" => {
            let target = MoonTargetKey::from_json(request.get("target")?)?;
            Some(
                handle_qualify_moon(handle, node, bindings, epoch, token, target, &mut cancel)
                    .await,
            )
        }
        "measure_moon_speed" => {
            let target = MoonTargetKey::from_json(request.get("target")?)?;
            let qualification = request
                .get("qualification")
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(0);
            let duration_ms = request
                .get("durationMs")
                .and_then(Value::as_u64)
                .and_then(|d| u32::try_from(d).ok())
                .unwrap_or(0);
            let mode = match request.get("mode").and_then(Value::as_str) {
                Some("upload") => PeerMeasurementMode::Upload,
                Some("download") => PeerMeasurementMode::Download,
                Some("both") => PeerMeasurementMode::Both,
                _ => {
                    return Some(json!({
                        "kind": "measure_moon_speed",
                        "epoch": epoch_str,
                        "token": token_str,
                        "target": target.json(),
                        "state": "unavailable",
                    }));
                }
            };
            let record_stages = request.get("probeReceipt").and_then(Value::as_u64) == Some(1);
            let live_progress = request.get("liveProgress").and_then(Value::as_u64) == Some(1);
            Some(
                handle_measure_moon(
                    handle,
                    node,
                    streams,
                    bindings,
                    epoch,
                    token,
                    target,
                    qualification,
                    duration_ms,
                    mode,
                    record_stages,
                    live_progress,
                    &mut cancel,
                )
                .await,
            )
        }
        _ => None,
    }
}

async fn verify_signed_moon_target(
    node: &NodeHandle,
    target: &MoonTargetKey,
) -> Option<(u64, u64, MoonEndpoint, u64)> {
    let (world, revision, root, endpoint, network) = target.parse()?;
    let moon = node
        .moons()
        .await
        .ok()?
        .into_iter()
        .find(|m| m.id == world)?;
    if moon.timestamp != revision
        || !moon
            .endpoint_candidates()
            .contains(&(root, endpoint.clone()))
    {
        return None;
    }
    Some((world, root, endpoint, network))
}

fn connect_error_json(error: &io::Error) -> Value {
    let kind = match error.kind() {
        io::ErrorKind::ConnectionRefused => "connection-refused",
        io::ErrorKind::ConnectionReset => "connection-reset",
        io::ErrorKind::ConnectionAborted => "connection-aborted",
        io::ErrorKind::NetworkUnreachable => "network-unreachable",
        io::ErrorKind::HostUnreachable => "host-unreachable",
        io::ErrorKind::NotConnected => "not-connected",
        io::ErrorKind::AddrNotAvailable => "address-not-available",
        io::ErrorKind::PermissionDenied => "permission-denied",
        io::ErrorKind::TimedOut => "timed-out",
        _ => "unknown",
    };
    let mut obj = json!({ "kind": kind });
    if let Some(raw) = error.raw_os_error().filter(|code| *code > 0) {
        obj["rawOsError"] = json!(raw);
    }
    obj
}

async fn connect_tcp_with_receipt(
    host: &HostedHost,
    binding: i64,
    address: SocketAddr,
    record_stages: bool,
) -> io::Result<tokio::net::TcpStream> {
    let socket = if address.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    if record_stages {
        let bits = host.protect_moon_with_receipt(socket.as_raw_fd(), binding)?;
        if bits & 1 == 0 {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "the Android Moon transport binding is unavailable",
            ));
        }
    } else {
        host.protect_moon(socket.as_raw_fd(), binding)?;
    }
    socket.connect(address).await
}

#[allow(clippy::too_many_arguments)]
async fn handle_probe_moon(
    handle: &Arc<HostedSessionHandle>,
    node: &NodeHandle,
    streams: &MoonTcpStreams,
    bindings: &watch::Receiver<Arc<Binding>>,
    epoch: i64,
    token: i64,
    target: MoonTargetKey,
    record_stages: bool,
    cancel: &mut watch::Receiver<bool>,
) -> Value {
    let binding = bindings.borrow().id();
    let base = |state: &str| {
        json!({
            "kind": "probe_moon",
            "epoch": epoch.to_string(),
            "token": token.to_string(),
            "target": target.json(),
            "state": state,
        })
    };
    let Some((world, root, endpoint, _network)) = verify_signed_moon_target(node, &target).await
    else {
        return base("target-changed");
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    let resolved = tokio::select! {
        biased;
        _ = cancel.changed() => return base("cancelled"),
        res = tokio::time::timeout_at(deadline, moon_paths::resolve_addresses(&handle.host, binding, &endpoint)) => res,
    };
    let addresses = match resolved {
        Ok(Ok(list)) if !list.is_empty() => list,
        _ => return base("dns-failed"),
    };
    let mut last_state = "unavailable";
    let mut last_connect_error: Option<Value> = None;
    for address in addresses {
        if handle.management_epoch() != epoch || bindings.borrow().id() != binding {
            return base("retired");
        }
        if endpoint.transport() == MoonTransport::Tcp {
            let connected = tokio::select! {
                biased;
                _ = cancel.changed() => return base("cancelled"),
                res = tokio::time::timeout_at(
                    deadline.min(tokio::time::Instant::now() + Duration::from_secs(3)),
                    connect_tcp_with_receipt(&handle.host, binding, address, record_stages),
                ) => res,
            };
            let stream = match connected {
                Ok(Ok(stream)) => stream,
                Ok(Err(err)) => {
                    last_state = if err.kind() == io::ErrorKind::ConnectionRefused {
                        "refused"
                    } else if err.kind() == io::ErrorKind::TimedOut {
                        "timeout"
                    } else {
                        "unavailable"
                    };
                    last_connect_error = Some(connect_error_json(&err));
                    continue;
                }
                Err(_) => {
                    last_state = "timeout";
                    continue;
                }
            };
            let probed = tokio::select! {
                biased;
                _ = cancel.changed() => return base("cancelled"),
                res = tokio::time::timeout_at(
                    deadline.min(tokio::time::Instant::now() + Duration::from_secs(3)),
                    streams.probe_moon_path(node, world, root, address, Some(stream)),
                ) => res,
            };
            match probed {
                Ok(Ok(elapsed)) => {
                    let mut reply = base("verified");
                    reply["elapsedMs"] = json!(elapsed);
                    reply["terminalReceipt"] = json!({
                        "version": 1,
                        "binding": binding.to_string(),
                        "phase": "probe",
                        "reason": "verified",
                    });
                    return reply;
                }
                Ok(Err(MoonDiagnosticError::Transport(err)))
                    if err.kind() == io::ErrorKind::ConnectionRefused =>
                {
                    last_state = "refused";
                }
                Err(_) => last_state = "timeout",
                Ok(Err(_)) => last_state = "unverified",
            }
        } else {
            let Some(path) =
                rusttier::ResolvedMoonEndpoint::udp_on_socket(world, root, address, binding)
            else {
                last_state = "unavailable";
                continue;
            };
            let probed = tokio::select! {
                biased;
                _ = cancel.changed() => return base("cancelled"),
                res = tokio::time::timeout_at(
                    deadline.min(tokio::time::Instant::now() + Duration::from_secs(3)),
                    node.probe_moon_path(path),
                ) => res,
            };
            match probed {
                Ok(Ok(elapsed)) => {
                    let mut reply = base("verified");
                    reply["elapsedMs"] = json!(elapsed);
                    reply["terminalReceipt"] = json!({
                        "version": 1,
                        "binding": binding.to_string(),
                        "phase": "probe",
                        "reason": "verified",
                    });
                    return reply;
                }
                Err(_) => last_state = "timeout",
                Ok(Err(_)) => last_state = "unavailable",
            }
        }
    }
    let mut reply = base(last_state);
    let mut receipt = json!({
        "version": 1,
        "binding": binding.to_string(),
        "phase": if last_connect_error.is_some() { "connect" } else { "probe" },
        "reason": if last_connect_error.is_some() { "connect-failed" } else { last_state },
    });
    if let Some(err) = last_connect_error {
        receipt["connectError"] = err;
    }
    reply["terminalReceipt"] = receipt;
    reply
}

#[allow(clippy::too_many_arguments)]
async fn handle_qualify_moon(
    handle: &Arc<HostedSessionHandle>,
    node: &NodeHandle,
    bindings: &watch::Receiver<Arc<Binding>>,
    epoch: i64,
    token: i64,
    target: MoonTargetKey,
    cancel: &mut watch::Receiver<bool>,
) -> Value {
    let binding = bindings.borrow().id();
    let base = |state: &str| {
        json!({
            "kind": "qualify_moon_speed",
            "epoch": epoch.to_string(),
            "token": token.to_string(),
            "target": target.json(),
            "state": state,
            "terminalReceipt": {
                "version": 1,
                "binding": binding.to_string(),
                "phase": "qualification",
                "reason": state,
            },
        })
    };
    let Some((_world, root, _endpoint, network)) = verify_signed_moon_target(node, &target).await
    else {
        return base("target-changed");
    };
    let support = tokio::select! {
        biased;
        _ = cancel.changed() => return base("cancelled"),
        res = node.peer_speed_test_support(root, network) => res,
    };
    match support {
        Ok(PeerSpeedTestSupport::Confirmed { moon_endpoint }) => {
            if !moon_endpoint {
                return base("qualification-required");
            }
            if handle.management_epoch() != epoch || bindings.borrow().id() != binding {
                return base("retired");
            }
            {
                let mut state = handle.state.lock().unwrap();
                let now = Instant::now();
                state
                    .qualifications
                    .retain(|_, grant| grant.expires_at > now);
                state.qualifications.insert(
                    token,
                    QualificationGrant {
                        token,
                        epoch,
                        binding,
                        target: target.clone(),
                        expires_at: now + QUALIFICATION_TTL,
                    },
                );
            }
            let mut reply = base("confirmed");
            reply["qualification"] = json!(token.to_string());
            reply["moonEndpoint"] = json!(true);
            reply
        }
        Ok(PeerSpeedTestSupport::Unconfirmed) => base("unconfirmed"),
        Err(PeerSpeedTestError::Unauthorized) => base("unauthorized"),
        Err(PeerSpeedTestError::Busy) => base("busy"),
        Err(PeerSpeedTestError::Timeout) => base("timeout"),
        Err(_) => base("unavailable"),
    }
}

fn encode_direction(direction: rusttier::PeerSpeedTestDirection) -> Value {
    json!({
        "bytesReceived": direction.bytes_received,
        "bytesSent": direction.bytes_sent,
        "durationMs": direction.duration.as_secs_f64() * 1000.0,
    })
}

#[allow(clippy::too_many_arguments)]
async fn handle_measure_moon(
    handle: &Arc<HostedSessionHandle>,
    node: &NodeHandle,
    streams: &MoonTcpStreams,
    bindings: &watch::Receiver<Arc<Binding>>,
    epoch: i64,
    token: i64,
    target: MoonTargetKey,
    qualification: i64,
    duration_ms: u32,
    mode: PeerMeasurementMode,
    record_stages: bool,
    live_progress: bool,
    cancel: &mut watch::Receiver<bool>,
) -> Value {
    let binding = bindings.borrow().id();
    let base = |state: &str, phase: &str, connect_err: Option<Value>| {
        let mut receipt = json!({
            "version": 1,
            "binding": binding.to_string(),
            "phase": phase,
            "reason": if connect_err.is_some() { "connect-failed" } else { state },
        });
        if let Some(err) = connect_err {
            receipt["connectError"] = err;
        }
        json!({
            "kind": "measure_moon_speed",
            "epoch": epoch.to_string(),
            "token": token.to_string(),
            "target": target.json(),
            "state": state,
            "terminalReceipt": receipt,
        })
    };
    let grant_valid = {
        let mut state = handle.state.lock().unwrap();
        let now = Instant::now();
        state
            .qualifications
            .retain(|_, grant| grant.expires_at > now);
        state
            .qualifications
            .remove(&qualification)
            .is_some_and(|g| {
                g.token == qualification
                    && g.epoch == epoch
                    && g.binding == binding
                    && g.target == target
                    && g.expires_at > now
            })
    };
    if !grant_valid {
        return base("qualification-required", "qualification", None);
    }
    let Ok(options) = PeerSpeedTestOptions::unpaced(duration_ms).validate_measurement() else {
        return base("unavailable", "measurement", None);
    };
    let Some((world, root, endpoint, network)) = verify_signed_moon_target(node, &target).await
    else {
        return base("target-changed", "lifecycle", None);
    };
    let transport_name = match endpoint.transport() {
        MoonTransport::Tcp => "tcp",
        MoonTransport::Udp => "udp",
    };
    let resolved = tokio::select! {
        biased;
        _ = cancel.changed() => return base("cancelled", "lifecycle", None),
        res = tokio::time::timeout(
            Duration::from_secs(4),
            moon_paths::resolve_addresses(&handle.host, binding, &endpoint),
        ) => res,
    };
    let addresses = match resolved {
        Ok(Ok(list)) if !list.is_empty() => list,
        _ => return base("dns-failed", "connect", None),
    };
    let mut address = addresses[0];
    let mut tcp_stream = None;
    if endpoint.transport() == MoonTransport::Tcp {
        let mut last_err = None;
        for candidate in addresses {
            let connected = tokio::select! {
                biased;
                _ = cancel.changed() => return base("cancelled", "lifecycle", None),
                res = tokio::time::timeout(
                    Duration::from_secs(3),
                    connect_tcp_with_receipt(&handle.host, binding, candidate, record_stages),
                ) => res,
            };
            match connected {
                Ok(Ok(stream)) => {
                    address = candidate;
                    tcp_stream = Some(stream);
                    break;
                }
                Ok(Err(err)) => {
                    last_err = Some(err);
                }
                Err(_) => {
                    last_err = Some(io::Error::from(io::ErrorKind::TimedOut));
                }
            }
        }
        if tcp_stream.is_none() {
            let err_kind = last_err.as_ref().map_or("unavailable", |e| {
                if e.kind() == io::ErrorKind::TimedOut {
                    "timeout"
                } else {
                    "unavailable"
                }
            });
            let err_json = last_err.as_ref().map(connect_error_json);
            return base(err_kind, "connect", err_json);
        }
    }

    let (progress_tx, mut progress_rx) = mpsc::channel(16);
    let (confirmed_tx, confirmed_rx) = watch::channel::<Option<PeerMeasurementResult>>(None);
    let observer = PeerMeasurementObserver {
        progress: live_progress.then_some(progress_tx),
        confirmed: Some(confirmed_tx),
    };
    let speed_target = MoonSpeedTestTarget {
        world,
        root,
        address,
        network_id: network,
    };
    let measure = async {
        if let Some(stream) = tcp_stream {
            streams
                .measurement_moon_path_with_observer(
                    node,
                    speed_target,
                    Some(stream),
                    options,
                    mode,
                    observer,
                )
                .await
        } else {
            let path = rusttier::ResolvedMoonEndpoint::udp_on_socket(world, root, address, binding)
                .ok_or(PeerSpeedTestError::Unavailable)?;
            node.moon_measurement_with_observer(path, network, options, mode, observer)
                .await
        }
    };
    tokio::pin!(measure);
    let mut seq = 0u64;
    let mut last_phase_order = 0u8;
    let mut last_elapsed = 0.0f64;
    let mut binding_watch = bindings.clone();
    binding_watch.borrow_and_update();
    let result = loop {
        tokio::select! {
            biased;
            _ = cancel.changed() => break Err(PeerSpeedTestError::Cancelled),
            _ = binding_watch.changed() => return base("retired", "lifecycle", None),
            Some(sample) = progress_rx.recv(), if live_progress => {
                if handle.management_epoch() != epoch || bindings.borrow().id() != binding {
                    continue;
                }
                let (phase_name, phase_order, source_name) = match sample.phase {
                    PeerSpeedTestPhase::Latency => ("latency", 0u8, None),
                    PeerSpeedTestPhase::Download => ("download", 1u8, Some("local-unique-received")),
                    PeerSpeedTestPhase::Upload => ("upload", 2u8, Some("local-submitted")),
                };
                let elapsed_ms = sample.elapsed.as_secs_f64() * 1000.0;
                if phase_order < last_phase_order || (phase_order == last_phase_order && elapsed_ms < last_elapsed) {
                    continue;
                }
                last_phase_order = phase_order;
                last_elapsed = elapsed_ms;
                seq += 1;
                let mut event = json!({
                    "kind": "moon_speed_progress",
                    "version": 1,
                    "epoch": epoch.to_string(),
                    "binding": binding.to_string(),
                    "token": token.to_string(),
                    "transport": transport_name,
                    "phase": phase_name,
                    "sequence": seq,
                    "elapsedMs": elapsed_ms,
                });
                if let Some(bps) = sample.bits_per_second {
                    event["mbps"] = json!(bps / 1_000_000.0);
                    if let Some(src) = source_name {
                        event["sampleSource"] = json!(src);
                    }
                }
                if let Some(rtt) = sample.rtt {
                    event["latencyMs"] = json!(rtt.as_secs_f64() * 1000.0);
                }
                if let Some(loaded) = sample.loaded_rtt {
                    event["loadedLatencyMs"] = json!(loaded.as_secs_f64() * 1000.0);
                }
                if let Some(jitter) = sample.jitter {
                    event["jitterMs"] = json!(jitter.as_secs_f64() * 1000.0);
                }
                let _ = handle.host.publish_management(&event.to_string());
            }
            res = &mut measure => break res,
        }
    };

    match result {
        Ok(report) => {
            let m = report.measurement;
            let mut reply = base("complete", "measurement", None);
            if let Some(upload) = m.upload {
                reply["upload"] = encode_direction(upload);
            }
            if let Some(download) = m.download {
                reply["download"] = encode_direction(download);
            }
            reply["latencyMs"] = json!(m.rtt.as_secs_f64() * 1000.0);
            if let Some(jitter) = m.jitter {
                reply["jitterMs"] = json!(jitter.as_secs_f64() * 1000.0);
            }
            reply
        }
        Err(error) => {
            let state_name = match error {
                PeerSpeedTestError::Unauthorized => "unauthorized",
                PeerSpeedTestError::Busy => "busy",
                PeerSpeedTestError::MeasurementUnconfirmed => "measurement-unconfirmed",
                PeerSpeedTestError::Timeout => "timeout",
                PeerSpeedTestError::Cancelled => "cancelled",
                PeerSpeedTestError::InvalidOptions
                | PeerSpeedTestError::Unavailable
                | PeerSpeedTestError::Runtime(_) => "unavailable",
            };
            let mut reply = base(state_name, "measurement", None);
            if mode == PeerMeasurementMode::Both
                && matches!(
                    state_name,
                    "timeout" | "unavailable" | "measurement-unconfirmed"
                )
                && handle.management_epoch() == epoch
                && bindings.borrow().id() == binding
                && verify_signed_moon_target(node, &target).await.is_some()
                && let Some(confirmed) = confirmed_rx.borrow().as_ref()
                && let Some(download) = confirmed.download
            {
                let mut partial = encode_direction(download);
                partial["version"] = json!(1);
                reply["confirmedDownload"] = partial;
            }
            reply
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusttier::{
        DisplayedPeerName, Identity, ManagedMoon, Moon, MoonRoot, PeerInfo, PeerNameSource,
        PeerNetworkIp, PeerPath, PeerRole,
    };

    #[test]
    fn peers_reply_reports_state_latency_ms_and_paths() {
        let empty = encode_peers_reply(
            7,
            42,
            "1122334455",
            false,
            &[],
            &BTreeMap::new(),
            &BTreeMap::new(),
            &BTreeMap::new(),
        );
        assert_eq!(empty["kind"], "peers");
        assert_eq!(empty["epoch"], "7");
        assert_eq!(empty["token"], "42");
        assert_eq!(empty["state"], "empty");
        assert_eq!(empty["nodeId"], "1122334455");
        assert_eq!(empty["online"], false);
        assert_eq!(empty["peers"], json!([]));

        let peer_id = Identity::generate(None).unwrap().address();
        let peer_key = peer_id.as_u64();
        let peer = PeerInfo {
            id: peer_id,
            version: Some((1, 16, 2)),
            latency_ms: Some(23),
            role: PeerRole::Leaf,
            bonded: false,
            bond_policy: None,
            bond_details: None,
            alive_links: 0,
            total_links: 0,
            paths: vec![
                PeerPath {
                    remote: "192.0.2.10:9993".parse().unwrap(),
                    last_send: 1,
                    last_receive: 2,
                    local_socket: 1,
                    local_port: 9993,
                    trusted_path_id: 0,
                    preferred: true,
                    expired: false,
                    interface: "wlan0".to_owned(),
                    bonded: false,
                    eligible: false,
                    metrics: None,
                },
                PeerPath {
                    remote: "192.0.2.11:9993".parse().unwrap(),
                    last_send: 1,
                    last_receive: 0,
                    local_socket: 1,
                    local_port: 9993,
                    trusted_path_id: 0,
                    preferred: false,
                    expired: true,
                    interface: "wlan0".to_owned(),
                    bonded: false,
                    eligible: false,
                    metrics: None,
                },
            ],
        };
        let names = BTreeMap::from([(
            peer_key,
            DisplayedPeerName {
                name: "home".to_owned(),
                source: PeerNameSource::LocalAlias,
            },
        )]);
        let addresses = BTreeMap::from([(
            peer_key,
            vec![PeerNetworkIp {
                address: "10.244.4.2".parse().unwrap(),
                network_id: 0x0102_0304_0506_0708,
            }],
        )]);
        let speed_networks = BTreeMap::from([(peer_key, vec![0x0102_0304_0506_0708])]);

        let observed = encode_peers_reply(
            7,
            43,
            "1122334455",
            true,
            &[peer],
            &names,
            &addresses,
            &speed_networks,
        );
        assert_eq!(observed["state"], "observed");
        assert_eq!(observed["online"], true);
        let entry = &observed["peers"][0];
        assert_eq!(entry["id"], peer_id.to_string());
        assert_eq!(entry["name"], "home");
        assert_eq!(entry["role"], "Leaf");
        assert_eq!(entry["latency"], 23);
        assert_eq!(entry["latencyMs"], 23);
        assert_eq!(entry["direct"], true);
        assert_eq!(
            entry["paths"],
            json!([
                { "preferred": true, "expired": false },
                { "preferred": false, "expired": true },
            ])
        );
        assert_eq!(entry["speedTestNetworks"], json!(["0102030405060708"]));
        assert_eq!(
            entry["networkIps"],
            json!([{ "networkId": "0102030405060708", "address": "10.244.4.2" }])
        );
    }

    #[test]
    fn moons_reply_includes_state_and_entries() {
        let root_id = 0x00aa_bbcc_ddee_u64;
        let moon = ManagedMoon {
            id: 0x1122_3344_5566_7788,
            seed: Some(root_id),
            name: "lab".to_owned(),
            definition: Some(Moon {
                id: 0x1122_3344_5566_7788,
                timestamp: 1234,
                signature: Vec::new(),
                updates_must_be_signed_by: Vec::new(),
                roots: vec![MoonRoot {
                    public_identity: format!("{root_id:010x}:0:deadbeef"),
                    stable_endpoints: vec!["192.0.2.5:9993".parse().unwrap()],
                }],
                extended_endpoints: BTreeMap::new(),
                has_endpoint_attachment: false,
            }),
            direct_root_path: true,
        };
        let reply = encode_moons_reply(3, 9, vec![moon]);
        assert_eq!(reply["kind"], "moons");
        assert_eq!(reply["epoch"], "3");
        assert_eq!(reply["token"], "9");
        assert_eq!(reply["state"], "moons");
        assert_eq!(reply["entries"][0]["id"], "1122334455667788");
        assert_eq!(reply["entries"][0]["revision"], 1234);
        assert_eq!(reply["entries"][0]["directRootPath"], true);
        assert_eq!(
            reply["entries"][0]["roots"][0]["endpoints"],
            json!(["udp://192.0.2.5:9993"])
        );
    }

    #[test]
    fn moon_mutation_reply_sets_applied_or_error_state() {
        for kind in ["apply", "deorbit"] {
            let ok = encode_moon_mutation_reply(kind, 4, 10, "1122334455667788", None);
            assert_eq!(ok["kind"], kind);
            assert_eq!(ok["epoch"], "4");
            assert_eq!(ok["token"], "10");
            assert_eq!(ok["state"], "applied");
            assert_eq!(ok["world"], "1122334455667788");
            assert!(ok["error"].is_null());

            let failed = encode_moon_mutation_reply(
                kind,
                4,
                11,
                "1122334455667788",
                Some("invalid Moon".to_owned()),
            );
            assert_eq!(failed["kind"], kind);
            assert_eq!(failed["state"], "error");
            assert_eq!(failed["error"], "invalid Moon");
        }
    }

    #[test]
    fn moon_diagnostics_reply_advertises_exact_capabilities() {
        let reply = encode_moon_diagnostics_reply(5, 12);
        assert_eq!(
            reply,
            json!({
                "kind": "moon_diagnostics",
                "epoch": "5",
                "token": "12",
                "state": "supported",
                "version": 1,
                "terminalReceipts": 1,
                "concurrentReads": 1,
                "liveProgress": 1,
                "probeReceipts": 0,
                "phaseReceipts": 0,
            })
        );
        assert!(reply.get("supported").is_none());
    }
}
