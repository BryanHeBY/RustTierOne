use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use getifaddrs::InterfaceFlags;
use ipnet::IpNet;
use rusttier::{NodeId, PathFamily};
use tokio::sync::watch;

use super::Binding;
use crate::tap::TapStates;

pub struct PeerPaths {
    blocked: Vec<IpNet>,
    hints: Vec<SocketAddr>,
    next: AtomicUsize,
}

impl PartialEq for PeerPaths {
    fn eq(&self, other: &Self) -> bool {
        self.blocked == other.blocked && self.hints == other.hints
    }
}

impl Eq for PeerPaths {}

impl PeerPaths {
    pub fn new(blocked: Vec<IpNet>, hints: Vec<SocketAddr>) -> Self {
        Self {
            blocked,
            hints,
            next: AtomicUsize::new(0),
        }
    }
}

#[derive(Default, PartialEq, Eq)]
pub struct UnderlayPolicy {
    bind: Vec<IpAddr>,
    interfaces: Vec<String>,
    blocked: Vec<IpNet>,
    peers: BTreeMap<u64, PeerPaths>,
}

impl UnderlayPolicy {
    pub fn new(
        bind: Vec<IpAddr>,
        interfaces: Vec<String>,
        blocked: Vec<IpNet>,
        peers: BTreeMap<u64, PeerPaths>,
    ) -> Self {
        Self {
            bind,
            interfaces,
            blocked,
            peers,
        }
    }

    pub(super) fn requires_binding(&self) -> bool {
        !self.bind.is_empty() && self.bind.iter().all(|ip| !ip.is_unspecified())
    }

    pub(super) fn allows_address(&self, address: IpAddr) -> bool {
        !self.blocked.iter().any(|prefix| prefix.contains(&address))
    }

    pub(super) fn allows_peer(&self, node: Option<NodeId>, address: IpAddr) -> bool {
        self.allows_address(address)
            && node
                .and_then(|node| self.peers.get(&node.as_u64()))
                .is_none_or(|peer| !peer.blocked.iter().any(|prefix| prefix.contains(&address)))
    }

    pub(super) fn path_hint(&self, node: NodeId, family: PathFamily) -> Option<SocketAddr> {
        let peer = self.peers.get(&node.as_u64())?;
        if peer.hints.is_empty() {
            return None;
        }
        let next = peer.next.fetch_add(1, Ordering::Relaxed) % peer.hints.len();
        peer.hints
            .iter()
            .cycle()
            .skip(next)
            .take(peer.hints.len())
            .copied()
            .find(|hint| family.accepts(*hint) && self.allows_peer(Some(node), hint.ip()))
    }

    fn allows_binding(&self, name: &str, ip: IpAddr) -> bool {
        if self
            .interfaces
            .iter()
            .any(|prefix| !prefix.is_empty() && name.starts_with(prefix))
            || !self.allows_address(ip)
            || name.starts_with("zt")
        {
            return false;
        }
        if self.bind.contains(&ip) {
            return true;
        }
        let eligible = self.bind.is_empty()
            || self
                .bind
                .iter()
                .any(|bind| bind.is_unspecified() && bind.is_ipv4() == ip.is_ipv4());
        eligible
            && !["tun", "tap"].iter().any(|prefix| name.starts_with(prefix))
            && !ip.is_loopback()
            && !ip.is_multicast()
            && !ip.is_unspecified()
            && !matches!(ip, IpAddr::V4(ip) if ip.is_link_local())
            && !matches!(ip, IpAddr::V6(ip) if ip.is_unicast_link_local())
    }
}

#[derive(Clone)]
pub(super) struct Underlay {
    policy: Arc<watch::Sender<UnderlayPolicy>>,
    taps: TapStates,
}

impl Underlay {
    pub fn new(policy: UnderlayPolicy, taps: TapStates) -> Self {
        Self {
            policy: Arc::new(watch::Sender::new(policy)),
            taps,
        }
    }

    pub fn policy(&self) -> watch::Ref<'_, UnderlayPolicy> {
        self.policy.borrow()
    }

    pub fn update(&self, policy: UnderlayPolicy) {
        self.policy.send_if_modified(|previous| {
            if *previous == policy {
                return false;
            }
            *previous = policy;
            true
        });
    }

    pub fn subscribe(&self) -> watch::Receiver<UnderlayPolicy> {
        self.policy.subscribe()
    }

    pub fn bindings(&self) -> io::Result<BTreeSet<Binding>> {
        let policy = self.policy();
        Ok(getifaddrs::getifaddrs()?
            .filter_map(|interface| {
                let ip = interface.address.ip_addr()?;
                let name = interface.name.split(':').next()?;
                let index = interface
                    .index
                    .or_else(|| getifaddrs::if_nametoindex(name).ok())?;
                if !interface.flags.contains(InterfaceFlags::UP)
                    || self.taps.contains_interface(index)
                    || !policy.allows_binding(name, ip)
                {
                    return None;
                }
                Some(Binding {
                    index,
                    name: name.to_owned(),
                    address: ip,
                })
            })
            .collect())
    }
}
