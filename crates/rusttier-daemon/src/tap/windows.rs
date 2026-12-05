//! Supervise one Windows virtual adapter per joined network and publish its status.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use ipnet::IpNet;
use rusttier::{FramePort, IpPort, NetworkConfig, NetworkStatus, NodeHandle, RuntimeError};
use rusttier_windows::{
    DnsOwner, InterfaceState, TunPolicy, serve_ethernet_tap, serve_managed_tun,
};
use tokio::sync::{oneshot, watch};
use tokio::task::{AbortHandle, JoinSet};

use crate::policy::{NetworkPolicies, NetworkPolicy};

pub enum Backend {
    Wintun(PathBuf),
    Tap,
}

enum NetworkPort {
    Ip(IpPort),
    Ethernet(FramePort),
}

impl Backend {
    async fn open(&self, node: &NodeHandle, network: u64) -> Result<NetworkPort, RuntimeError> {
        match self {
            Self::Wintun(_) => node
                .ip_port_with_local_addresses(network, Vec::new())
                .await
                .map(NetworkPort::Ip),
            Self::Tap => node.frame_port(network).await.map(NetworkPort::Ethernet),
        }
    }
}

impl NetworkPort {
    fn configuration(&self) -> watch::Receiver<Option<NetworkConfig>> {
        match self {
            Self::Ip(port) => port.configuration(),
            Self::Ethernet(port) => port.configuration(),
        }
    }

    async fn serve(
        self,
        backend: &Backend,
        policy: watch::Receiver<TunPolicy>,
        status: watch::Sender<Option<InterfaceState>>,
    ) -> io::Result<()> {
        match (self, backend) {
            (Self::Ip(port), Backend::Wintun(dll)) => {
                serve_managed_tun(port, dll, policy, status).await
            }
            (Self::Ethernet(port), Backend::Tap) => serve_ethernet_tap(port, policy, status).await,
            _ => unreachable!("port was opened for this backend"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TapState {
    Ready(String),
    Failed(i32),
}

struct Device {
    status: watch::Receiver<Option<InterfaceState>>,
    error: Option<i32>,
}

#[derive(Clone, Default)]
pub struct TapStates(Arc<RwLock<HashMap<u64, Device>>>);

impl TapStates {
    pub fn get(&self, network: u64) -> Option<TapState> {
        let states = self.0.read().unwrap();
        let device = states.get(&network)?;
        if let Some(interface) = device.status.borrow().as_ref() {
            Some(TapState::Ready(interface.name.clone()))
        } else {
            device.error.map(TapState::Failed)
        }
    }

    pub fn contains_interface(&self, index: u32) -> bool {
        self.0.read().unwrap().values().any(|device| {
            device
                .status
                .borrow()
                .as_ref()
                .is_some_and(|status| status.index == index)
        })
    }

    pub fn contains_address(&self, address: IpAddr) -> bool {
        self.0.read().unwrap().values().any(|device| {
            device.status.borrow().as_ref().is_some_and(|state| {
                state.addresses.iter().any(|prefix| {
                    IpNet::new(prefix.address, prefix.prefix_len)
                        .is_ok_and(|network| network.contains(&address))
                })
            })
        })
    }

    fn set_error(&self, network: u64, error: Option<i32>) {
        if let Some(device) = self.0.write().unwrap().get_mut(&network) {
            device.error = error;
        }
    }
}

pub async fn run(
    node: NodeHandle,
    states: TapStates,
    policies: NetworkPolicies,
    backend: Backend,
    dns_owner: DnsOwner,
    mut stop: oneshot::Receiver<()>,
) {
    let mut membership = node.memberships();
    let mut tasks = JoinSet::new();
    let mut handles: HashMap<u64, AbortHandle> = HashMap::new();
    let backend = Arc::new(backend);
    let (availability, online) = watch::channel(false);
    let mut poll = tokio::time::interval(Duration::from_secs(1));
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        let networks = membership.borrow_and_update().clone();
        handles.retain(|network, task| {
            if task.is_finished() {
                states.0.write().unwrap().remove(network);
                false
            } else {
                true
            }
        });
        for network in networks {
            handles.entry(network).or_insert_with(|| {
                let (status, receiver) = watch::channel(None);
                states.0.write().unwrap().insert(
                    network,
                    Device {
                        status: receiver,
                        error: None,
                    },
                );
                tasks.spawn(serve_network(
                    node.clone(),
                    network,
                    states.clone(),
                    policies.clone(),
                    (status, online.clone()),
                    Arc::clone(&backend),
                    dns_owner.clone(),
                ))
            });
        }
        tokio::select! {
            _ = &mut stop => break,
            _ = poll.tick() => {
                let Ok(online) = node.is_online().await else { break };
                availability.send_if_modified(|current| {
                    let changed = *current != online;
                    *current = online;
                    changed
                });
            }
            update = membership.changed() => {
                if update.is_err() {
                    break;
                }
            }
            task = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Err(error)) = task && !error.is_cancelled() {
                    eprintln!("rusttier-one Windows adapter worker failed: {error}");
                }
            }
        }
    }
    tasks.shutdown().await;
    states.0.write().unwrap().clear();
}

async fn serve_network(
    node: NodeHandle,
    network: u64,
    states: TapStates,
    policies: NetworkPolicies,
    (status, mut online): (watch::Sender<Option<InterfaceState>>, watch::Receiver<bool>),
    backend: Arc<Backend>,
    dns_owner: DnsOwner,
) {
    let mut membership = node.memberships();
    let mut policy = policies.subscribe(network);
    let (settings, changes) = watch::channel(tun_policy(
        &policy.borrow_and_update(),
        *online.borrow_and_update(),
    ));
    while membership.has_changed().is_ok() && membership.borrow_and_update().contains(&network) {
        let result = match backend.open(&node, network).await {
            Ok(port) => {
                let mut network_config = port.configuration();
                let mut adapter = status.subscribe();
                let mut dns = dns_owner.rule(node.id(), network);
                let mut dns_error = None;
                let mut dns_retry = tokio::time::interval(Duration::from_secs(5));
                dns_retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                let tunnel = port.serve(&backend, changes.clone(), status.clone());
                tokio::pin!(tunnel);
                loop {
                    let settings_now = policy.borrow_and_update().clone();
                    let online_now = *online.borrow_and_update();
                    let next = tun_policy(&settings_now, online_now);
                    settings.send_if_modified(|current| {
                        if *current == next {
                            return false;
                        }
                        *current = next;
                        true
                    });
                    let configured = adapter.borrow_and_update().is_some();
                    let error = {
                        let config = network_config.borrow_and_update();
                        let desired = config
                            .as_ref()
                            .filter(|config| {
                                configured && settings_now.dns && config.status == NetworkStatus::Ok
                            })
                            .map(|config| &config.dns);
                        dns.sync(desired).err().map(|error| error.to_string())
                    };
                    if error != dns_error {
                        if let Some(error) = &error {
                            eprintln!("rusttier-one Windows DNS for {network:016x}: {error}");
                        }
                        dns_error = error;
                    }
                    tokio::select! {
                        result = &mut tunnel => break result,
                        _ = dns_retry.tick(), if dns_error.is_some() => {},
                        Ok(()) = network_config.changed() => {},
                        Ok(()) = adapter.changed() => {},
                        Ok(()) = policy.changed() => {},
                        Ok(()) = online.changed() => {},
                    }
                }
            }
            Err(error) => Err(io::Error::other(error)),
        };
        if let Err(error) = result {
            let code = error
                .raw_os_error()
                .unwrap_or(windows_sys::Win32::Foundation::ERROR_GEN_FAILURE as i32);
            if states.get(network) != Some(TapState::Failed(code)) {
                eprintln!("rusttier-one Windows adapter for {network:016x}: {error}");
            }
            states.set_error(network, Some(code));
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(2)) => {},
                _ = membership.changed() => {},
            }
        } else {
            states.set_error(network, None);
        }
        settings.send_replace(tun_policy(
            &policy.borrow_and_update(),
            *online.borrow_and_update(),
        ));
    }
}

fn tun_policy(policy: &NetworkPolicy, online: bool) -> TunPolicy {
    TunPolicy {
        allow_managed: policy.managed,
        allow_global: policy.global,
        allow_default: policy.default_route && online,
        allowed_prefixes: policy.allowed_prefixes().to_vec(),
    }
}
