//! Supervise the Linux TAP worker assigned to each joined network and publish interface state.

use std::collections::{BTreeSet, HashMap};
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use rusttier::NodeHandle;
use rusttier_linux::{InterfaceAddressSnapshot, IpNet};
use tokio::sync::watch;
use tokio::task::{AbortHandle, JoinSet};

use crate::policy::NetworkPolicies;

mod bridge;
mod device;
mod frames;
mod link;
mod queues;
mod workers;

pub(crate) use device::open_tun;
pub use workers::{TapWorkers, WorkerOptions};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TapState {
    Ready(String),
    Failed(i32),
}

type LocalGatewayRoutes = HashMap<u32, (String, BTreeSet<IpNet>)>;

#[derive(Clone)]
pub struct TapStates {
    pub(crate) write_drops: Arc<crate::metrics::QueueDrops>,
    states: Arc<RwLock<HashMap<u64, TapState>>>,
    interfaces: Arc<RwLock<HashMap<u32, Vec<IpNet>>>>,
    local_gateway_routes: Arc<RwLock<LocalGatewayRoutes>>,
    gateway_routes_tx: Arc<watch::Sender<u64>>,
    address_snapshot: Arc<Mutex<Option<(Instant, InterfaceAddressSnapshot)>>>,
    source_addresses: Arc<watch::Sender<BTreeSet<IpAddr>>>,
    route_snapshots: crate::routes::RouteSnapshots,
    route_protocol: crate::routes::ManagedProtocol,
    route_table: crate::routes::ManagedTable,
    devicemap: Option<Arc<PathBuf>>,
}

impl Default for TapStates {
    fn default() -> Self {
        let (source_addresses, _) = watch::channel(BTreeSet::new());
        let (gateway_routes_tx, _) = watch::channel(0u64);
        Self {
            write_drops: Arc::default(),
            states: Arc::default(),
            interfaces: Arc::default(),
            local_gateway_routes: Arc::default(),
            gateway_routes_tx: Arc::new(gateway_routes_tx),
            address_snapshot: Arc::default(),
            source_addresses: Arc::new(source_addresses),
            route_snapshots: crate::routes::RouteSnapshots::default(),
            route_protocol: crate::routes::ManagedProtocol::default(),
            route_table: crate::routes::ManagedTable::default(),
            devicemap: None,
        }
    }
}

pub(crate) fn is_return_route_source(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(ip) => !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast(),
        IpAddr::V6(ip) => {
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && !ip.is_unicast_link_local()
        }
    }
}

impl TapStates {
    pub fn new(
        home: &Path,
        route_protocol: crate::routes::ManagedProtocol,
        route_table: crate::routes::ManagedTable,
    ) -> Self {
        Self {
            devicemap: Some(Arc::new(home.join("devicemap"))),
            route_protocol,
            route_table,
            ..Self::default()
        }
    }

    pub fn get(&self, network: u64) -> Option<TapState> {
        self.states.read().unwrap().get(&network).cloned()
    }

    pub fn contains_interface(&self, index: u32) -> bool {
        self.interfaces.read().unwrap().contains_key(&index)
    }

    pub fn contains_address(&self, address: IpAddr) -> bool {
        self.interfaces
            .read()
            .unwrap()
            .values()
            .flatten()
            .any(|prefix| prefix.contains(&address))
    }

    pub fn interface_indices(&self) -> BTreeSet<u32> {
        self.interfaces.read().unwrap().keys().copied().collect()
    }

    pub fn return_route_sources(&self) -> BTreeSet<IpAddr> {
        self.interfaces
            .read()
            .unwrap()
            .values()
            .flatten()
            .map(IpNet::addr)
            .filter(|&addr| is_return_route_source(addr))
            .collect()
    }

    pub fn subscribe_source_addresses(&self) -> watch::Receiver<BTreeSet<IpAddr>> {
        self.source_addresses.subscribe()
    }

    pub(crate) fn publish_source_addresses(&self) {
        let next = self.return_route_sources();
        self.source_addresses.send_if_modified(|current| {
            if *current == next {
                return false;
            }
            *current = next;
            true
        });
    }

    pub(crate) fn set_local_gateway_routes(
        &self,
        index: u32,
        name: String,
        subnets: BTreeSet<IpNet>,
    ) {
        let changed = {
            let mut guard = self.local_gateway_routes.write().unwrap();
            if subnets.is_empty() {
                guard.remove(&index).is_some()
            } else {
                let next = (name, subnets);
                if guard.get(&index) == Some(&next) {
                    false
                } else {
                    guard.insert(index, next);
                    true
                }
            }
        };
        if changed {
            self.gateway_routes_tx.send_modify(|revision| {
                *revision = revision.wrapping_add(1);
            });
        }
    }

    pub(crate) fn remove_local_gateway_routes(&self, index: u32) {
        let removed = self
            .local_gateway_routes
            .write()
            .unwrap()
            .remove(&index)
            .is_some();
        if removed {
            self.gateway_routes_tx.send_modify(|revision| {
                *revision = revision.wrapping_add(1);
            });
        }
    }

    pub(crate) fn local_gateway_entries(&self) -> Vec<(u32, String, BTreeSet<IpNet>)> {
        self.local_gateway_routes
            .read()
            .unwrap()
            .iter()
            .map(|(&index, (name, subnets))| (index, name.clone(), subnets.clone()))
            .collect()
    }

    pub(crate) fn subscribe_local_gateway_routes(&self) -> watch::Receiver<u64> {
        self.gateway_routes_tx.subscribe()
    }

    pub fn route_table(&self) -> crate::routes::ManagedTable {
        self.route_table
    }

    fn observed_addresses(&self, index: u32, name: &str) -> io::Result<Vec<IpNet>> {
        let mut cached = self.address_snapshot.lock().unwrap();
        if cached
            .as_ref()
            .is_none_or(|(at, _)| at.elapsed() >= Duration::from_secs(1))
        {
            *cached = Some((Instant::now(), InterfaceAddressSnapshot::read()?));
        }
        let (_, snapshot) = cached.as_ref().unwrap();
        Ok(snapshot.addresses(index, name))
    }

    fn invalidate_address_snapshot(&self) {
        *self.address_snapshot.lock().unwrap() = None;
    }

    fn set(&self, network: u64, state: TapState) {
        self.states.write().unwrap().insert(network, state);
    }

    fn remove(&self, network: u64) {
        self.states.write().unwrap().remove(&network);
    }
}

pub async fn run(node: NodeHandle, states: TapStates, policies: NetworkPolicies, queues: usize) {
    let mut membership = node.memberships();
    let mut tasks = JoinSet::new();
    let mut handles: HashMap<u64, AbortHandle> = HashMap::new();
    loop {
        let networks = membership.borrow_and_update().clone();
        handles.retain(|network, task| {
            // Losing membership closes the FramePort. Let its worker close all
            // queue descriptors before allowing a replacement for the same ID.
            if !task.is_finished() {
                return true;
            }
            states.remove(*network);
            false
        });
        for network in networks {
            handles.entry(network).or_insert_with(|| {
                tasks.spawn(serve_network(
                    node.clone(),
                    network,
                    states.clone(),
                    policies.clone(),
                    queues,
                ))
            });
        }
        tokio::select! {
            update = membership.changed() => {
                if update.is_err() {
                    return;
                }
            }
            task = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Err(error)) = task && !error.is_cancelled() {
                    eprintln!("rusttier-one TAP worker failed: {error}");
                }
            }
        }
    }
}

async fn serve_network(
    node: NodeHandle,
    network: u64,
    states: TapStates,
    policies: NetworkPolicies,
    queues: usize,
) {
    let mut membership = node.memberships();
    loop {
        if membership.has_changed().is_err() || !membership.borrow_and_update().contains(&network) {
            states.remove(network);
            return;
        }
        let result = match node.frame_port(network).await {
            Ok(mut port) => {
                bridge::run_port(node.clone(), &mut port, &states, &policies, network, queues).await
            }
            Err(error) => Err(io::Error::other(error)),
        };
        if let Err(error) = result {
            let state = TapState::Failed(error.raw_os_error().unwrap_or(libc::EIO));
            if states.get(network).as_ref() != Some(&state) {
                eprintln!("rusttier-one TAP for {network:016x}: {error}");
            }
            states.set(network, state);
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                _ = membership.changed() => {}
            }
        } else {
            states.remove(network);
        }
    }
}

type MulticastGroup = ([u8; 6], u32);
