use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use rusttier::{
    FramePort, FrameSender, NetworkConfig, NetworkStatus, NodeHandle, OwnedFrame, RuntimeError,
};
use rusttier_linux::{IpNet, ManagedAddresses};
use tokio::task::{AbortHandle, JoinSet};
use tun_rs::AsyncDevice;

use crate::dns::LinkDns;
use crate::policy::{NetworkPolicies, NetworkPolicy};
use crate::routes::ManagedRoutes;

mod device;
mod queues;
mod workers;

pub(crate) use device::open_tun;
use queues::{TapQueues, write_frame};
pub use workers::{TapWorkers, WorkerOptions};

const HEADER_LEN: usize = 14;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TapState {
    Ready(String),
    Failed(i32),
}

#[derive(Clone, Default)]
pub struct TapStates {
    states: Arc<RwLock<HashMap<u64, TapState>>>,
    interfaces: Arc<RwLock<HashMap<u32, Vec<IpNet>>>>,
    devicemap: Option<Arc<PathBuf>>,
}

impl TapStates {
    pub fn new(home: &Path) -> Self {
        Self {
            devicemap: Some(Arc::new(home.join("devicemap"))),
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

    fn set(&self, network: u64, state: TapState) {
        self.states.write().unwrap().insert(network, state);
    }

    fn remove(&self, network: u64) {
        self.states.write().unwrap().remove(&network);
    }
}

struct TapInterface {
    index: u32,
    states: TapStates,
}

impl Drop for TapInterface {
    fn drop(&mut self) {
        self.states.interfaces.write().unwrap().remove(&self.index);
    }
}

pub async fn run(node: NodeHandle, states: TapStates, policies: NetworkPolicies, queues: usize) {
    let mut membership = node.memberships();
    let mut tasks = JoinSet::new();
    let mut handles: HashMap<u64, AbortHandle> = HashMap::new();
    loop {
        let networks = membership.borrow_and_update().clone();
        handles.retain(|network, task| {
            if networks.contains(network) && !task.is_finished() {
                return true;
            }
            task.abort();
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
    loop {
        let result = match node.frame_port(network).await {
            Ok(mut port) => run_port(&node, &mut port, &states, &policies, network, queues).await,
            Err(error) => Err(io::Error::other(error)),
        };
        if let Err(error) = result {
            let state = TapState::Failed(error.raw_os_error().unwrap_or(libc::EIO));
            if states.get(network).as_ref() != Some(&state) {
                eprintln!("rusttier-one TAP for {network:016x}: {error}");
            }
            states.set(network, state);
        } else {
            states.remove(network);
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

type MulticastGroup = ([u8; 6], u32);

async fn run_port(
    node: &NodeHandle,
    port: &mut FramePort,
    states: &TapStates,
    policies: &NetworkPolicies,
    network: u64,
    queue_count: usize,
) -> io::Result<()> {
    let mut subscriptions = BTreeSet::new();
    let result = bridge(
        node,
        port,
        states,
        policies,
        network,
        queue_count,
        &mut subscriptions,
    )
    .await;
    for (mac, adi) in subscriptions {
        let _ = port.multicast(mac, adi, false).await;
    }
    result
}

async fn bridge(
    node: &NodeHandle,
    port: &mut FramePort,
    states: &TapStates,
    policies: &NetworkPolicies,
    network: u64,
    queue_count: usize,
    subscriptions: &mut BTreeSet<MulticastGroup>,
) -> io::Result<()> {
    let mut configuration = port.configuration();
    let sender = port.sender();
    let mut policy_updates = policies.subscribe();
    let mut tap = None;
    let mut buffer = vec![0; 65_536];
    let mut scan = tokio::time::interval(Duration::from_secs(1));
    scan.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut route_retry = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_secs(5),
        Duration::from_secs(5),
    );
    route_retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        let config = configuration.borrow_and_update().clone();
        let Some(config) = config else { return Ok(()) };
        let policy = policy_updates
            .borrow_and_update()
            .get(&network)
            .cloned()
            .unwrap_or_default();
        if config.status != NetworkStatus::Ok {
            tap = None;
            states.remove(network);
            sync_groups(port, subscriptions, BTreeSet::new()).await?;
            if configuration.changed().await.is_err() {
                return Ok(());
            }
            continue;
        }
        if tap.is_none() {
            let device = Tap::open(&config, states, queue_count > 1)?;
            let queues = (queue_count > 1)
                .then(|| {
                    TapQueues::attach(
                        &device.device,
                        &device.name,
                        sender.clone(),
                        device.mtu,
                        queue_count,
                    )
                })
                .transpose()?;
            tap = Some((queues, device));
        }
        let (queues, tap) = tap.as_mut().unwrap();
        tap.apply(&config, &policy).await?;
        if let Some(queues) = queues.as_ref() {
            queues.set_mtu(tap.mtu);
        }
        tap.apply_routes(
            &config,
            &policy,
            default_route_available(node, &config, &policy).await?,
        )
        .await;
        tap.dns.configure(&config.dns, policy.dns);
        sync_groups(port, subscriptions, tap.groups()).await?;
        states.set(network, TapState::Ready(tap.name.clone()));

        loop {
            tokio::select! {
                update = configuration.changed() => {
                    if update.is_err() {
                        return Ok(());
                    }
                    break;
                }
                _ = policy_updates.changed() => break,
                error = async { queues.as_mut().unwrap().stopped().await }, if queues.is_some() => return Err(error),
                size = tap.device.recv(&mut buffer), if queues.is_none() => {
                    let size = size?;
                    if size == 0 {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                    if size <= HEADER_LEN + usize::from(tap.mtu)
                        && let Some(frame) = decode_frame(&buffer[..size])
                    {
                        forward_frame(&sender, frame).await?;
                    }
                }
                frame = port.receive_guarded() => {
                    let Some(frame) = frame else { return Ok(()) };
                    if let Some(queues) = queues.as_ref() {
                        queues.deliver(frame);
                    } else if frame.frame().payload.len() <= usize::from(tap.mtu) {
                        write_frame(&tap.device, &frame).await?;
                    }
                }
                _ = scan.tick() => {
                    if tap.reconcile_addresses().await? {
                        tap.apply_routes(&config, &policy, default_route_available(node, &config, &policy).await?).await;
                    }
                    sync_groups(port, subscriptions, tap.groups()).await?;
                }
                _ = route_retry.tick() => tap.apply_routes(&config, &policy, default_route_available(node, &config, &policy).await?).await,
            }
        }
    }
}

async fn default_route_available(
    node: &NodeHandle,
    config: &NetworkConfig,
    policy: &NetworkPolicy,
) -> io::Result<bool> {
    if policy.managed
        && policy.default_route
        && config
            .routes
            .iter()
            .any(|route| route.target.prefix_len == 0)
    {
        return node.is_online().await.map_err(io::Error::other);
    }
    Ok(false)
}

struct Tap {
    dns: LinkDns,
    device: Arc<AsyncDevice>,
    name: String,
    mac: [u8; 6],
    mtu: u16,
    addresses: ManagedAddresses,
    routes: ManagedRoutes,
    interface: TapInterface,
}

impl Tap {
    fn open(config: &NetworkConfig, states: &TapStates, multi_queue: bool) -> io::Result<Self> {
        let mtu = validate_mtu(config.mtu)?;
        let legacy = states.devicemap.as_deref().and_then(|path| {
            device::legacy_name(path, config.id).unwrap_or_else(|error| {
                eprintln!("rusttier-one could not read {}: {error}", path.display());
                None
            })
        });
        let (name, device) = device::create(config.id, legacy.as_deref(), multi_queue)?;
        device.set_mtu(mtu)?;
        device.set_mac_address(config.mac)?;
        device.enabled(true)?;
        let index = device.if_index()?;
        // Preserve secondary addresses during a primary address change. Containers
        // may mount this read-only, so reconciliation also handles a kernel cascade.
        let _ = fs::write(
            format!("/proc/sys/net/ipv4/conf/{name}/promote_secondaries"),
            "1\n",
        );
        let routes = ManagedRoutes::new(index)?;
        states.interfaces.write().unwrap().insert(index, Vec::new());
        Ok(Self {
            device: Arc::new(device),
            name,
            mac: config.mac,
            mtu,
            addresses: ManagedAddresses::default(),
            routes,
            dns: LinkDns::start(index, config.id),
            interface: TapInterface {
                index,
                states: states.clone(),
            },
        })
    }

    async fn apply(&mut self, config: &NetworkConfig, policy: &NetworkPolicy) -> io::Result<()> {
        let mtu = validate_mtu(config.mtu)?;
        if mtu != self.mtu {
            self.device.set_mtu(mtu)?;
            self.mtu = mtu;
        }
        if self.mac != config.mac {
            self.device.enabled(false)?;
            self.device.set_mac_address(config.mac)?;
            self.device.enabled(true)?;
            self.mac = config.mac;
        }
        self.addresses.set_desired(
            config
                .assigned_addresses
                .iter()
                .filter_map(|prefix| IpNet::new(prefix.address, prefix.prefix_len).ok())
                .filter(|&net| net.prefix_len() != 0 && policy.allows(net))
                .collect(),
        );
        self.reconcile_addresses().await?;
        Ok(())
    }

    async fn reconcile_addresses(&mut self) -> io::Result<bool> {
        let changed = self
            .addresses
            .reconcile(self.interface.index, &self.name, |error| {
                eprintln!("rusttier-one addresses for {}: {error}", self.name);
            })
            .await?;
        if changed {
            self.interface
                .states
                .interfaces
                .write()
                .unwrap()
                .insert(self.interface.index, self.addresses.actual().to_vec());
        }
        Ok(changed)
    }

    async fn apply_routes(&mut self, config: &NetworkConfig, policy: &NetworkPolicy, online: bool) {
        let addresses = self
            .addresses
            .actual()
            .iter()
            .map(|net| net.addr())
            .collect::<Vec<_>>();
        let connected = self
            .addresses
            .actual()
            .iter()
            .filter(|net| self.addresses.desired().contains(net))
            .copied()
            .collect();
        self.routes
            .apply(config, policy, &connected, &addresses, online)
            .await;
    }

    fn groups(&self) -> BTreeSet<MulticastGroup> {
        let mut groups: BTreeSet<_> = self
            .addresses
            .actual()
            .iter()
            .map(|net| resolution_group(net.addr()))
            .collect();
        if let Ok(entries) = fs::read_to_string("/proc/net/dev_mcast") {
            groups.extend(device_groups(&entries, &self.name));
        }
        groups
    }
}

fn validate_mtu(mtu: u32) -> io::Result<u16> {
    if !(1280..=10_000).contains(&mtu) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid ZeroTier MTU",
        ));
    }
    Ok(mtu as u16)
}

fn resolution_group(address: IpAddr) -> MulticastGroup {
    match address {
        IpAddr::V4(ip) => ([0xff; 6], u32::from(ip)),
        IpAddr::V6(ip) => {
            let octets = ip.octets();
            ([0x33, 0x33, 0xff, octets[13], octets[14], octets[15]], 0)
        }
    }
}

fn device_groups(entries: &str, name: &str) -> impl Iterator<Item = MulticastGroup> {
    entries.lines().filter_map(move |line| {
        let mut fields = line.split_whitespace();
        if fields.nth(1)? != name {
            return None;
        }
        let mac = fields.nth(2)?;
        if mac.len() != 12 || !mac.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        let raw = u64::from_str_radix(mac, 16).ok()?.to_be_bytes();
        Some((raw[2..].try_into().unwrap(), 0))
    })
}

async fn sync_groups(
    port: &FramePort,
    subscribed: &mut BTreeSet<MulticastGroup>,
    current: BTreeSet<MulticastGroup>,
) -> io::Result<()> {
    let removed: Vec<_> = subscribed.difference(&current).copied().collect();
    for (mac, adi) in removed {
        port.multicast(mac, adi, false)
            .await
            .map_err(io::Error::other)?;
        subscribed.remove(&(mac, adi));
    }
    for (mac, adi) in current {
        if !subscribed.contains(&(mac, adi)) {
            port.multicast(mac, adi, true)
                .await
                .map_err(io::Error::other)?;
            subscribed.insert((mac, adi));
        }
    }
    Ok(())
}

fn decode_frame(bytes: &[u8]) -> Option<OwnedFrame> {
    let (header, payload) = bytes.split_first_chunk::<HEADER_LEN>()?;
    Some(OwnedFrame {
        destination: header[..6].try_into().unwrap(),
        source: header[6..12].try_into().unwrap(),
        ether_type: u16::from_be_bytes([header[12], header[13]]),
        vlan_id: 0,
        payload: payload.to_vec(),
    })
}

async fn forward_frame(sender: &FrameSender, frame: OwnedFrame) -> io::Result<()> {
    match sender.send(frame).await {
        // The core can revoke authorization while a frame is being read from the TAP.
        Err(RuntimeError::Io(error)) if error.kind() == io::ErrorKind::PermissionDenied => Ok(()),
        result => result.map_err(io::Error::other),
    }
}

fn ethernet_header(frame: &OwnedFrame) -> [u8; HEADER_LEN] {
    let mut header = [0; HEADER_LEN];
    header[..6].copy_from_slice(&frame.destination);
    header[6..12].copy_from_slice(&frame.source);
    header[12..].copy_from_slice(&frame.ether_type.to_be_bytes());
    header
}

#[cfg(test)]
mod tests {
    use std::ffi::CString;
    use std::future::pending;

    use rusttier::{
        AddressPrefix, DirectoryStateStore, IncomingPacket, ManagedDns, ManagedRoute, NodeOptions,
        NodeRuntime, OutgoingPacket, WireTransport,
    };

    use super::*;

    #[test]
    fn ethernet_framing_preserves_tagged_wire_bytes() {
        let packet = [
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x81, 0, 0, 9, 0x86, 0xdd, 0x60,
        ];
        let frame = decode_frame(&packet).unwrap();
        assert_eq!(frame.destination, [0, 1, 2, 3, 4, 5]);
        assert_eq!(frame.source, [6, 7, 8, 9, 10, 11]);
        assert_eq!(frame.ether_type, 0x8100);
        assert_eq!(frame.vlan_id, 0);
        assert_eq!(ethernet_header(&frame), packet[..HEADER_LEN]);
        assert_eq!(frame.payload, packet[HEADER_LEN..]);
        assert!(decode_frame(&packet[..HEADER_LEN - 1]).is_none());
    }

    #[test]
    fn multicast_inputs_match_linux_port_semantics() {
        assert_eq!(
            resolution_group("10.12.34.56".parse().unwrap()),
            ([0xff; 6], 0x0a0c2238)
        );
        assert_eq!(
            resolution_group("fd12::12:3456".parse().unwrap()),
            ([0x33, 0x33, 0xff, 0x12, 0x34, 0x56], 0)
        );
        let devices = "2 rt0 1 0 333300000001\n3 rt1 2 0 01005e000001\n2 rt0 1 0 +33300000001";
        assert_eq!(
            device_groups(devices, "rt0").collect::<Vec<_>>(),
            [([0x33, 0x33, 0, 0, 0, 1], 0)]
        );
    }

    fn prefix(ip: &str, prefix_len: u8) -> AddressPrefix {
        AddressPrefix {
            address: ip.parse().unwrap(),
            prefix_len,
        }
    }

    fn route_fixture() -> NetworkConfig {
        NetworkConfig {
            id: 1,
            mac: [2, 0, 1, 2, 3, 4],
            name: "route test".into(),
            status: NetworkStatus::Ok,
            public: false,
            mtu: 1500,
            dhcp: false,
            bridge: false,
            broadcast_enabled: true,
            port_error: 0,
            revision: 1,
            assigned_addresses: vec![prefix("10.219.2.1", 24), prefix("fd18:1234::12", 64)],
            routes: vec![
                ManagedRoute {
                    target: prefix("192.168.229.38", 24),
                    via: Some("10.219.2.254".parse().unwrap()),
                    metric: 71,
                    flags: 0,
                },
                ManagedRoute {
                    target: prefix("fd18:4321::", 64),
                    via: None,
                    metric: 72,
                    flags: 0,
                },
                ManagedRoute {
                    target: prefix("8.8.8.0", 24),
                    via: None,
                    metric: 73,
                    flags: 0,
                },
            ],
            multicast_subscriptions: Vec::new(),
            dns: ManagedDns {
                domain: String::new(),
                servers: Vec::new(),
            },
            authentication_url: String::new(),
            sso: None,
        }
    }

    #[tokio::test]
    #[ignore = "requires ip, /dev/net/tun, and CAP_NET_ADMIN in an isolated Linux network namespace"]
    async fn kernel_managed_addresses_survive_primary_removal() {
        use ipnet::IpNet;

        let mut config = route_fixture();
        config.assigned_addresses.push(prefix("10.219.2.2", 24));
        let policy = NetworkPolicy::default();
        let mut tap = Tap::open(&config, &TapStates::default(), false).unwrap();
        let promotion = format!("/proc/sys/net/ipv4/conf/{}/promote_secondaries", tap.name);
        assert_eq!(fs::read_to_string(&promotion).unwrap().trim(), "1");
        fs::write(&promotion, "0\n").unwrap();
        tap.apply(&config, &policy).await.unwrap();

        config.assigned_addresses.remove(0);
        tap.apply(&config, &policy).await.unwrap();
        let assigned = tap.device.addresses().unwrap();
        assert!(!assigned.contains(&"10.219.2.1".parse().unwrap()));
        assert!(assigned.contains(&"10.219.2.2".parse().unwrap()));

        ip(&["address", "del", "fd18:1234::12/64", "dev", &tap.name]);
        assert!(
            !tap.device
                .addresses()
                .unwrap()
                .contains(&"fd18:1234::12".parse().unwrap())
        );
        tap.reconcile_addresses().await.unwrap();
        assert!(
            tap.device
                .addresses()
                .unwrap()
                .contains(&"fd18:1234::12".parse().unwrap())
        );

        fs::write(&promotion, "1\n").unwrap();
        ip(&["address", "add", "10.219.2.3/24", "dev", &tap.name]);
        ip(&["address", "add", "10.219.2.2/25", "dev", &tap.name]);
        config.assigned_addresses.push(prefix("10.219.2.2", 25));
        tap.apply(&config, &policy).await.unwrap();

        config.assigned_addresses.clear();
        tap.apply(&config, &policy).await.unwrap();
        let assigned = |net: &str| {
            tap.addresses
                .actual()
                .contains(&net.parse::<IpNet>().unwrap())
        };
        assert!(!assigned("10.219.2.2/24"));
        assert!(!assigned("fd18:1234::12/64"));
        assert!(assigned("10.219.2.2/25"));
        assert!(assigned("10.219.2.3/24"));
    }

    #[tokio::test]
    #[ignore = "requires /dev/net/tun and CAP_NET_ADMIN in an isolated Linux network namespace"]
    async fn kernel_managed_routes_are_reconciled() {
        use route_manager::AsyncRouteManager;

        let mut config = route_fixture();
        config.routes[0].via = Some("192.168.231.254".parse().unwrap());
        config.routes.push(ManagedRoute {
            target: prefix("192.168.231.0", 24),
            via: None,
            metric: 0,
            flags: 0,
        });
        let policy = NetworkPolicy::default();
        let mut tap = Tap::open(&config, &TapStates::default(), false).unwrap();
        let index = tap.device.if_index().unwrap();
        let mut manager = AsyncRouteManager::new().unwrap();
        tap.apply(&config, &policy).await.unwrap();
        let source_route = route_manager::Route::new("fd18:4321::".parse().unwrap(), 64)
            .with_source("fd18:1234::".parse().unwrap(), 64)
            .with_if_index(index)
            .with_metric(1024)
            .with_table(libc::RT_TABLE_MAIN);
        manager.add(&source_route).await.unwrap();
        tap.apply_routes(&config, &policy, false).await;
        let routes = manager.list().await.unwrap();
        let installed = |target: &str, routes: &[route_manager::Route]| {
            let target: IpAddr = target.parse().unwrap();
            routes.iter().any(|route| {
                route.if_index() == Some(index)
                    && route.destination() == target
                    && route.source_prefix() == 0
            })
        };
        let source_route_present = |routes: &[route_manager::Route]| {
            routes.iter().any(|route| {
                route.if_index() == Some(index)
                    && route.destination() == source_route.destination()
                    && route.source() == source_route.source()
                    && route.source_prefix() == source_route.source_prefix()
            })
        };
        assert!(routes.iter().any(|route| route.if_index() == Some(index)
            && route.destination() == "192.168.229.0".parse::<IpAddr>().unwrap()
            && route.gateway() == Some("192.168.231.254".parse().unwrap())
            && route.metric() == Some(5000)));
        assert!(installed("192.168.231.0", &routes));
        assert!(installed("fd18:4321::", &routes));
        assert!(source_route_present(&routes));
        assert!(!installed("8.8.8.0", &routes));

        let external = route_manager::Route::new("192.168.230.0".parse().unwrap(), 24)
            .with_table(libc::RT_TABLE_MAIN)
            .with_if_index(index)
            .with_metric(174);
        manager.add(&external).await.unwrap();
        config.routes[0].via = Some("192.168.231.253".parse().unwrap());
        config.routes.remove(1);
        tap.apply_routes(&config, &policy, false).await;
        let routes = manager.list().await.unwrap();
        assert!(routes.iter().any(|route| route.if_index() == Some(index)
            && route.gateway() == Some("192.168.231.253".parse().unwrap())
            && route.metric() == Some(5000)));
        assert!(!installed("fd18:4321::", &routes));
        assert!(source_route_present(&routes));
        assert!(installed("192.168.230.0", &routes));

        config.routes.clear();
        tap.apply_routes(&config, &policy, false).await;
        let routes = manager.list().await.unwrap();
        assert!(!installed("192.168.229.0", &routes));
        assert!(!installed("192.168.231.0", &routes));
        assert!(installed("192.168.230.0", &routes));
        assert!(source_route_present(&routes));
    }

    #[tokio::test]
    #[ignore = "requires ip, /dev/net/tun, and CAP_NET_ADMIN in an isolated Linux network namespace"]
    async fn kernel_withdrawn_routes_stay_unmanaged_after_an_admin_replaces_them() {
        let mut config = route_fixture();
        let policy = NetworkPolicy::default();
        let mut tap = Tap::open(&config, &TapStates::default(), false).unwrap();
        tap.apply(&config, &policy).await.unwrap();
        tap.apply_routes(&config, &policy, false).await;

        let name = tap.name.clone();
        let targets = [("-4", "192.168.229.0/24"), ("-6", "fd18:4321::/64")];
        let assert_routes = |protocol| {
            for (family, prefix) in targets {
                let routes = ip(&[
                    family, "route", "show", "exact", prefix, "dev", &name, "proto", protocol,
                ]);
                assert!(
                    !routes.is_empty(),
                    "missing {prefix} with protocol {protocol}"
                );
            }
        };
        let replace = |protocol| {
            ip(&[
                "-4",
                "route",
                "replace",
                targets[0].1,
                "via",
                "10.219.2.254",
                "dev",
                &name,
                "src",
                "10.219.2.1",
                "metric",
                "5000",
                "proto",
                protocol,
            ]);
            ip(&[
                "-6",
                "route",
                "replace",
                targets[1].1,
                "dev",
                &name,
                "metric",
                "1024",
                "proto",
                protocol,
            ]);
        };
        assert_routes("static");

        replace("boot");
        config.routes.clear();
        tap.apply_routes(&config, &policy, false).await;
        assert_routes("boot");

        // The administrator can later use the same fields as the old managed route.
        replace("static");
        tap.apply_routes(&config, &policy, false).await;
        assert_routes("static");
    }

    fn ip(args: &[&str]) -> String {
        let result = std::process::Command::new("ip")
            .args(args)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "ip {args:?}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        String::from_utf8(result.stdout).unwrap()
    }

    #[tokio::test]
    #[ignore = "requires ip, /dev/net/tun, and CAP_NET_ADMIN in an isolated Linux network namespace"]
    async fn kernel_default_routes_keep_device_bound_udp_on_underlay() {
        struct Underlay(String);
        impl Drop for Underlay {
            fn drop(&mut self) {
                let _ = std::process::Command::new("ip")
                    .args(["link", "del", &self.0])
                    .output();
            }
        }
        let name = format!("phy{:x}", std::process::id());
        ip(&["link", "add", &name, "type", "dummy"]);
        let physical = Underlay(name);
        ip(&["link", "set", &physical.0, "up"]);
        ip(&["address", "add", "192.0.2.36/24", "dev", &physical.0]);
        ip(&[
            "-6",
            "address",
            "add",
            "2001:db8:9::36/64",
            "dev",
            &physical.0,
        ]);
        ip(&["route", "add", "default", "dev", &physical.0]);
        ip(&["-6", "route", "add", "default", "dev", &physical.0]);

        let lookup = |destination: &str| {
            let result = ip(&["-j", "route", "get", destination]);
            serde_json::from_str::<serde_json::Value>(&result).unwrap()[0]["dev"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        let packets = || {
            let result = ip(&["-j", "-s", "link", "show", "dev", &physical.0]);
            serde_json::from_str::<serde_json::Value>(&result).unwrap()[0]["stats64"]["tx"]["packets"].as_u64().unwrap()
        };
        let addresses = ["198.51.100.96", "2001:db8:19::96"];
        let states = TapStates::default();
        let (interfaces, transport, _) = crate::wire::Interfaces::bind(
            crate::wire::Underlay::new(crate::wire::UnderlayPolicy::default(), states.clone()),
            0,
            crate::wire::TransportOptions::default(),
        )
        .unwrap();
        let mut config = route_fixture();
        config.routes = vec![
            ManagedRoute {
                target: prefix("0.0.0.0", 0),
                via: Some("10.219.2.254".parse().unwrap()),
                metric: 75,
                flags: 0,
            },
            ManagedRoute {
                target: prefix("::", 0),
                via: None,
                metric: 75,
                flags: 0,
            },
        ];
        let mut policy = NetworkPolicy::default();
        let mut tap = Tap::open(&config, &states, false).unwrap();
        tap.apply(&config, &policy).await.unwrap();
        tap.apply_routes(&config, &policy, true).await;
        assert_eq!(lookup(addresses[0]), physical.0);
        assert_eq!(lookup(addresses[1]), physical.0);
        policy.default_route = true;
        tap.apply_routes(&config, &policy, false).await;
        assert_eq!(lookup(addresses[0]), physical.0);
        tap.apply_routes(&config, &policy, true).await;

        for destination in addresses {
            assert_eq!(lookup(destination), tap.name);
            let before = packets();
            transport
                .send(OutgoingPacket {
                    socket: -1,
                    remote: (destination.parse::<IpAddr>().unwrap(), 9993).into(),
                    payload: b"underlay routing test".to_vec(),
                    ttl: 0,
                })
                .await
                .unwrap();
            assert!(packets() > before);
        }

        // The known exit remains selected if the node loses upstream reachability.
        tap.apply_routes(&config, &policy, false).await;
        for destination in addresses {
            assert_eq!(lookup(destination), tap.name);
        }

        ip(&[
            "route",
            "del",
            "128.0.0.0/1",
            "via",
            "10.219.2.254",
            "dev",
            &tap.name,
        ]);
        tap.apply_routes(&config, &policy, false).await;
        assert_eq!(lookup(addresses[0]), physical.0);
        assert_eq!(lookup(addresses[1]), tap.name);
        tap.apply_routes(&config, &policy, true).await;
        assert_eq!(lookup(addresses[0]), tap.name);

        policy.default_route = false;
        tap.apply_routes(&config, &policy, false).await;
        assert_eq!(lookup(addresses[0]), physical.0);
        assert_eq!(lookup(addresses[1]), physical.0);
        drop(interfaces);
    }

    struct Detached;

    impl WireTransport for Detached {
        async fn receive(&self, _: &mut [u8]) -> io::Result<IncomingPacket> {
            pending().await
        }

        async fn send(&self, _: OutgoingPacket) -> io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn an_unauthorized_tap_frame_does_not_fail_the_worker() {
        let home = tempfile::tempdir().unwrap();
        let store = DirectoryStateStore::open(home.path()).unwrap();
        let runtime = NodeRuntime::start(store, Detached, NodeOptions::default())
            .await
            .unwrap();
        let node = runtime.handle();
        let network = 0x123456789a000001;
        node.join(network).await.unwrap();
        let port = node.frame_port(network).await.unwrap();
        let sender = port.sender();
        let frame = decode_frame(&[0; HEADER_LEN + 1]).unwrap();
        assert!(matches!(
            sender.send(frame.clone()).await,
            Err(RuntimeError::Io(error)) if error.kind() == io::ErrorKind::PermissionDenied
        ));
        forward_frame(&sender, frame.clone()).await.unwrap();
        node.leave(network).await.unwrap();
        assert!(forward_frame(&sender, frame).await.is_err());
        runtime.shutdown().await.unwrap();
    }

    #[tokio::test]
    #[ignore = "requires ip, /dev/net/tun, and CAP_NET_ADMIN in an isolated Linux network namespace"]
    async fn kernel_tap_follows_authorized_membership() {
        let directory = tempfile::tempdir().unwrap();
        let store = DirectoryStateStore::open(directory.path()).unwrap();
        let runtime = NodeRuntime::start(store, Detached, NodeOptions::default())
            .await
            .unwrap();
        let node = runtime.handle();
        let states = TapStates::default();
        let policies = NetworkPolicies::open(directory.path()).unwrap();
        let task = tokio::spawn(run(node.clone(), states.clone(), policies, 1));
        let network = 0xff0a000000000001;

        // The native core gives this ad-hoc network an IPv4 /8 and a 6plane address locally.
        node.join(network).await.unwrap();
        let name = tokio::time::timeout(Duration::from_secs(12), async {
            loop {
                match states.get(network) {
                    Some(TapState::Ready(name)) => break name,
                    Some(TapState::Failed(error)) => panic!("Linux TAP creation failed: {error}"),
                    None => tokio::time::sleep(Duration::from_millis(25)).await,
                }
            }
        })
        .await
        .unwrap();
        let interface = CString::new(name.as_str()).unwrap();
        let interface_exists = || {
            // SAFETY: The name is a valid NUL-terminated string for the duration of the call.
            unsafe { libc::if_nametoindex(interface.as_ptr()) != 0 }
        };
        assert!(interface_exists());
        let config = node.network(network).await.unwrap().unwrap();
        let ipv4 = config
            .assigned_addresses
            .iter()
            .find(|address| address.address.is_ipv4())
            .unwrap();
        let routes = fs::read_to_string("/proc/net/route").unwrap();
        assert!(
            routes
                .lines()
                .any(|line| line.split_whitespace().next() == Some(&name))
        );
        assert_eq!(ipv4.prefix_len, 8);

        let index = getifaddrs::if_nametoindex(&name).unwrap();
        let assigned = format!("{}/{}", ipv4.address, ipv4.prefix_len);
        ip(&["address", "del", &assigned, "dev", &name]);
        tokio::time::timeout(Duration::from_secs(3), async {
            while !getifaddrs::getifaddrs().unwrap().any(|entry| {
                entry.index == Some(index) && entry.address.ip_addr() == Some(ipv4.address)
            }) {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(states.get(network), Some(TapState::Ready(name)));

        node.leave(network).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while interface_exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        runtime.shutdown().await.unwrap();
        task.await.unwrap();
    }
}
