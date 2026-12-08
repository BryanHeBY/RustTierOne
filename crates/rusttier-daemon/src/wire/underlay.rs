//! Select eligible underlay addresses and enforce physical and per-peer path policy.

use std::collections::{BTreeMap, BTreeSet};
#[cfg(target_os = "linux")]
use std::fs;
use std::io;
#[cfg(target_os = "linux")]
use std::net::Ipv6Addr;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use getifaddrs::InterfaceFlags;
use ipnet::IpNet;
use rusttier::{AddressScope, NodeId, PathFamily, address_scope};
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

    pub(super) fn allows_address(&self, address: IpAddr) -> bool {
        !self.blocked.iter().any(|prefix| prefix.contains(&address))
    }

    pub(super) fn allows_relay(&self, remote: SocketAddr, binding: Option<&Binding>) -> bool {
        self.allows_address(remote.ip())
            && match binding {
                Some(binding) => self.retains_binding(binding),
                // Loopback relays use the kernel's local route without an explicit bind.
                None => !self.blocks_interface("lo"),
            }
    }

    pub(super) fn retains_binding(&self, binding: &Binding) -> bool {
        self.allows_binding(&binding.name, binding.address, true)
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

    fn allows_binding(&self, name: &str, ip: IpAddr, automatic: bool) -> bool {
        if self.blocks_interface(name) || !self.allows_address(ip) || name.starts_with("zt") {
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
            && automatic
            && !["lo", "tun", "tap"]
                .iter()
                .any(|prefix| name.starts_with(prefix))
            && matches!(
                address_scope(ip),
                AddressScope::Global
                    | AddressScope::Private
                    | AddressScope::PseudoPrivate
                    | AddressScope::Shared
            )
    }

    fn blocks_interface(&self, name: &str) -> bool {
        self.interfaces
            .iter()
            .any(|prefix| !prefix.is_empty() && name.starts_with(prefix))
    }
}

#[derive(Clone)]
pub(crate) struct Underlay {
    policy: Arc<watch::Sender<UnderlayPolicy>>,
    interface_events: Arc<watch::Sender<()>>,
    #[cfg(feature = "moon-endpoints")]
    path_revision: Arc<std::sync::atomic::AtomicU64>,
    taps: TapStates,
}

impl Underlay {
    pub fn new(policy: UnderlayPolicy, taps: TapStates) -> Self {
        Self {
            policy: Arc::new(watch::Sender::new(policy)),
            interface_events: Arc::new(watch::Sender::new(())),
            #[cfg(feature = "moon-endpoints")]
            path_revision: Arc::default(),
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
            #[cfg(feature = "moon-endpoints")]
            self.mark_path_changed();
            true
        });
    }

    pub fn subscribe(&self) -> watch::Receiver<UnderlayPolicy> {
        self.policy.subscribe()
    }

    #[cfg(feature = "moon-endpoints")]
    pub(crate) fn path_revision(&self) -> u64 {
        self.path_revision.load(Ordering::SeqCst)
    }

    #[cfg(feature = "moon-endpoints")]
    pub(super) fn mark_path_changed(&self) {
        self.path_revision.fetch_add(1, Ordering::SeqCst);
    }

    pub(super) fn interfaces_changed(&self) {
        self.interface_events.send_replace(());
    }

    pub(super) async fn wait_for_binding_loss(&self, binding: Option<&Binding>) {
        let Some(binding) = binding else {
            return std::future::pending().await;
        };
        let mut events = self.interface_events.subscribe();
        loop {
            if self
                .bindings()
                .is_ok_and(|bindings| !bindings.contains(binding))
            {
                return;
            }
            if events.changed().await.is_err() {
                return;
            }
        }
    }

    pub(super) fn allows_peer(&self, node: Option<NodeId>, address: IpAddr) -> bool {
        // Physical paths must not recurse through any of this node's TAPs.
        !self.taps.contains_address(address) && self.policy().allows_peer(node, address)
    }

    pub(super) fn bindings(&self) -> io::Result<BTreeSet<Binding>> {
        let interfaces = getifaddrs::getifaddrs()?;
        // getifaddrs exposes link flags, not IPv6 address flags. Read these
        // after taking the address snapshot so new entries have flags too.
        #[cfg(target_os = "linux")]
        let ipv6_flags = fs::read_to_string("/proc/net/if_inet6")
            .ok()
            .map(|table| ipv6_address_flags(&table));
        let policy = self.policy();
        Ok(interfaces
            .filter_map(|interface| {
                let ip = interface.address.ip_addr()?;
                #[cfg(target_os = "linux")]
                let name = interface.name.split(':').next()?;
                #[cfg(target_os = "macos")]
                let name = interface.name.as_str();
                #[cfg(windows)]
                let name = if interface.description.is_empty() {
                    &interface.name
                } else {
                    &interface.description
                };
                let index = interface
                    .index
                    .or_else(|| getifaddrs::if_nametoindex(name).ok())?;
                #[cfg(target_os = "linux")]
                let flags = match (ip, &ipv6_flags) {
                    (IpAddr::V6(ip), Some(flags)) => *flags.get(&(index, ip))?,
                    _ => 0,
                };
                #[cfg(target_os = "linux")]
                let (ready, automatic) = (
                    flags & (libc::IFA_F_TENTATIVE | libc::IFA_F_DADFAILED) == 0,
                    flags & libc::IFA_F_TEMPORARY == 0,
                );
                #[cfg(windows)]
                let (ready, automatic) = {
                    let (bindable, automatic) =
                        rusttier_windows::socket::unicast_source_state(index, ip).ok()?;
                    let name = name.to_ascii_lowercase();
                    if ["zerotier", "rusttier", "wintun"]
                        .iter()
                        .any(|prefix| name.starts_with(prefix))
                    {
                        return None;
                    }
                    (
                        bindable && interface.flags.contains(InterfaceFlags::RUNNING),
                        automatic && interface.flags.contains(InterfaceFlags::BROADCAST),
                    )
                };
                #[cfg(target_os = "macos")]
                let (ready, automatic) = (
                    !rusttier::is_overlay_interface(name)
                        && interface.flags.contains(InterfaceFlags::RUNNING),
                    interface.flags.contains(InterfaceFlags::BROADCAST),
                );
                if !interface.flags.contains(InterfaceFlags::UP)
                    || !ready
                    || self.taps.contains_interface(index)
                    || !policy.allows_binding(name, ip, automatic)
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

#[cfg(target_os = "linux")]
fn ipv6_address_flags(table: &str) -> BTreeMap<(u32, Ipv6Addr), u32> {
    table
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let ip = Ipv6Addr::from_bits(u128::from_str_radix(fields.next()?, 16).ok()?);
            let index = u32::from_str_radix(fields.next()?, 16).ok()?;
            let flags = u32::from_str_radix(fields.nth(2)?, 16).ok()?;
            Some(((index, ip), flags))
        })
        .collect()
}
