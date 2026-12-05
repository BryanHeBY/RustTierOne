//! Bind joined networks to Darwin utun interfaces and expose their live status.

#[path = "macos_dns.rs"]
mod dns;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use rusttier::{NetworkStatus, NodeHandle};
use rusttier_macos::{InterfaceState, TunPolicy, serve_managed_tun};
use tokio::sync::watch;
use tokio::task::{AbortHandle, JoinSet};

use crate::policy::{NetworkPolicies, NetworkPolicy};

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
        device
            .status
            .borrow()
            .as_ref()
            .map(|interface| TapState::Ready(interface.name.clone()))
            .or_else(|| device.error.map(TapState::Failed))
    }

    pub fn contains_interface(&self, index: u32) -> bool {
        self.any_interface(|interface| interface.index == index)
    }

    pub fn contains_address(&self, address: IpAddr) -> bool {
        self.any_interface(|interface| {
            interface
                .addresses
                .iter()
                .any(|prefix| prefix.contains(&address))
        })
    }

    fn any_interface(&self, test: impl Fn(&InterfaceState) -> bool) -> bool {
        self.0
            .read()
            .unwrap()
            .values()
            .any(|device| device.status.borrow().as_ref().is_some_and(&test))
    }

    fn set_error(&self, network: u64, error: i32) {
        if let Some(device) = self.0.write().unwrap().get_mut(&network) {
            device.error = Some(error);
        }
    }
}

pub async fn run(node: NodeHandle, states: TapStates, policies: NetworkPolicies) {
    let resolver = dns::Resolver::start(node.id())
        .inspect_err(|error| {
            eprintln!("rusttier-one could not start macOS DNS management: {error}");
        })
        .ok();
    let mut memberships = node.memberships();
    let mut tasks = JoinSet::new();
    let mut handles: HashMap<u64, AbortHandle> = HashMap::new();
    let (availability, online) = watch::channel(false);
    let mut check = tokio::time::interval(Duration::from_secs(1));
    check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        let networks = memberships.borrow_and_update().clone();
        handles.retain(|network, task| {
            if networks.contains(network) && !task.is_finished() {
                return true;
            }
            task.abort();
            states.0.write().unwrap().remove(network);
            false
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
                    status,
                    online.clone(),
                    resolver.as_ref().map(|resolver| resolver.rule(network)),
                ))
            });
        }
        tokio::select! {
            _ = check.tick() => {
                let Ok(online) = node.is_online().await else { break };
                availability.send_if_modified(|current| {
                    let changed = *current != online;
                    *current = online;
                    changed
                });
            }
            changed = memberships.changed() => {
                if changed.is_err() {
                    break;
                }
            }
            task = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Err(error)) = task && !error.is_cancelled() {
                    eprintln!("rusttier-one utun worker failed: {error}");
                }
            }
        }
    }
    tasks.shutdown().await;
}

async fn serve_network(
    node: NodeHandle,
    network: u64,
    states: TapStates,
    policies: NetworkPolicies,
    status: watch::Sender<Option<InterfaceState>>,
    mut online: watch::Receiver<bool>,
    dns: Option<dns::Rule>,
) {
    let mut policy = policies.subscribe(network);
    loop {
        let result = match node.ip_port_with_local_addresses(network, Vec::new()).await {
            Ok(port) => {
                let mut config = port.configuration();
                let mut interface = status.subscribe();
                let (settings, changes) = watch::channel(tun_policy(
                    &policy.borrow_and_update(),
                    *online.borrow_and_update(),
                ));
                let tunnel = serve_managed_tun(port, changes, status.clone());
                tokio::pin!(tunnel);
                loop {
                    let policy_now = policy.borrow_and_update().clone();
                    let online_now = *online.borrow_and_update();
                    let next = tun_policy(&policy_now, online_now);
                    settings.send_if_modified(|current| {
                        if *current == next {
                            return false;
                        }
                        *current = next;
                        true
                    });
                    if let Some(rule) = &dns {
                        let config = config.borrow_and_update();
                        let interface = interface.borrow_and_update();
                        let allowed = config
                            .as_ref()
                            .filter(|config| policy_now.dns && config.status == NetworkStatus::Ok)
                            .map(|config| &config.dns);
                        rule.sync(interface.as_ref().zip(allowed));
                    }
                    tokio::select! {
                        result = &mut tunnel => break result,
                        Ok(()) = policy.changed() => {},
                        Ok(()) = online.changed() => {},
                        Ok(()) = config.changed(), if dns.is_some() => {},
                        Ok(()) = interface.changed(), if dns.is_some() => {},
                    }
                }
            }
            Err(error) => Err(std::io::Error::other(error)),
        };
        if let Some(rule) = &dns {
            rule.sync(None);
        }
        let Err(error) = result else { return };
        let code = error.raw_os_error().unwrap_or(libc::EIO);
        if states.get(network) != Some(TapState::Failed(code)) {
            eprintln!("rusttier-one utun for {network:016x}: {error}");
        }
        states.set_error(network, code);
        tokio::time::sleep(Duration::from_secs(2)).await;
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
